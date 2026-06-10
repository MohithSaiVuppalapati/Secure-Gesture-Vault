"""
gesture_locker.py  —  Secure Gesture Vault  (Backend Core)
============================================================
Layers:
  1. Database  – SQLite via sqlite3 (Users, ProtectedFolders, AuditLogs)
  2. Auth       – bcrypt password hashing, session tokens
  3. Encryption – per-user Fernet keys, AES-128 wrapped by Fernet
  4. Vault      – multi-folder protect / lock / unlock / remove
  5. Gesture    – MediaPipe hand landmark classifier (unchanged API)
  6. Audit      – every security event written to DB + log file

Public surface consumed by the UI layer:
    vault = GestureVault()

    vault.register(username, password)          → (ok, msg)
    vault.login(username, password)             → (ok, msg)
    vault.logout()
    vault.current_user                          → dict | None

    vault.add_folder(path_str)                  → (ok, msg)
    vault.remove_folder(folder_id)              → (ok, msg)
    vault.lock_folder(folder_id)                → (ok, msg)
    vault.unlock_folder(folder_id)              → (ok, msg)
    vault.lock_all()                            → list[(ok, msg)]
    vault.unlock_all()                          → list[(ok, msg)]
    vault.get_folders()                         → list[dict]
    vault.get_folder_status(folder_id)          → dict

    vault.get_audit_logs(limit=50)              → list[dict]

    # Gesture helpers (used by UI camera loop)
    classifier = GestureClassifier()
    classifier.classify(hand_landmarks)         → str gesture name
"""

from __future__ import annotations

import os
import stat
import json
import logging
import sqlite3
import secrets
import hashlib
import tempfile
import shutil
from datetime import datetime
from pathlib import Path
from typing import Optional

import bcrypt
from cryptography.fernet import Fernet

# ─── Paths ────────────────────────────────────────────────────────────────────
BASE_DIR   = Path(__file__).parent
DB_PATH    = BASE_DIR / "vault.db"
KEYS_DIR   = BASE_DIR / ".vault_keys"      # per-user key files  (chmod 700)
LOG_FILE   = BASE_DIR / "security_audit.log"

KEYS_DIR.mkdir(exist_ok=True)
try:
    KEYS_DIR.chmod(0o700)
except Exception:
    pass

# ─── Logging ──────────────────────────────────────────────────────────────────
logging.basicConfig(
    filename=str(LOG_FILE),
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-8s | %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("GestureVault")


# ══════════════════════════════════════════════════════════════════════════════
#  DATABASE LAYER
# ══════════════════════════════════════════════════════════════════════════════

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT    UNIQUE NOT NULL,
    password_hash TEXT    NOT NULL,
    created_at    TEXT    NOT NULL,
    last_login    TEXT
);

CREATE TABLE IF NOT EXISTS protected_folders (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id         INTEGER NOT NULL,
    folder_name     TEXT    NOT NULL,
    folder_path     TEXT    NOT NULL,
    status          TEXT    NOT NULL DEFAULT 'unlocked',
    date_added      TEXT    NOT NULL,
    last_locked     TEXT,
    last_unlocked   TEXT,
    FOREIGN KEY (user_id) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER,
    username    TEXT,
    event_type  TEXT    NOT NULL,
    folder_id   INTEGER,
    folder_name TEXT,
    auth_method TEXT,
    details     TEXT,
    timestamp   TEXT    NOT NULL
);
"""


def get_db() -> sqlite3.Connection:
    """Return a thread-safe DB connection with row_factory set."""
    conn = sqlite3.connect(str(DB_PATH), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db():
    with get_db() as conn:
        conn.executescript(SCHEMA)
    logger.info("Database initialised at %s", DB_PATH)


# ══════════════════════════════════════════════════════════════════════════════
#  ENCRYPTION LAYER
# ══════════════════════════════════════════════════════════════════════════════

def _key_path(user_id: int) -> Path:
    return KEYS_DIR / f"user_{user_id}.key"


def load_or_create_user_key(user_id: int) -> bytes:
    """Load existing Fernet key for user or generate a new one."""
    kp = _key_path(user_id)
    if kp.exists():
        return kp.read_bytes()
    key = Fernet.generate_key()
    kp.write_bytes(key)
    try:
        kp.chmod(0o600)
    except Exception:
        pass
    logger.info("New encryption key created for user_id=%d", user_id)
    return key


def get_fernet(user_id: int) -> Fernet:
    return Fernet(load_or_create_user_key(user_id))


def encrypt_folder(folder: Path, fernet: Fernet) -> int:
    """Encrypt every non-.enc file in *folder* recursively. Returns count."""
    count = 0
    for fp in list(folder.rglob("*")):
        if fp.is_file() and not fp.name.endswith(".enc"):
            try:
                data      = fp.read_bytes()
                enc_data  = fernet.encrypt(data)
                enc_path  = fp.with_suffix(fp.suffix + ".enc")
                enc_path.write_bytes(enc_data)
                fp.unlink()
                count += 1
            except Exception as exc:
                logger.error("Encrypt failed for %s: %s", fp, exc)
    return count


def decrypt_folder(folder: Path, fernet: Fernet) -> int:
    """Decrypt every .enc file in *folder* recursively. Returns count."""
    count = 0
    for fp in list(folder.rglob("*.enc")):
        if fp.is_file():
            try:
                data      = fp.read_bytes()
                dec_data  = fernet.decrypt(data)
                orig_path = fp.with_name(fp.name[:-4])   # strip .enc
                orig_path.write_bytes(dec_data)
                fp.unlink()
                count += 1
            except Exception as exc:
                logger.error("Decrypt failed for %s: %s", fp, exc)
    return count


def _set_folder_permissions(folder: Path, locked: bool):
    """Best-effort permission restriction / restore."""
    try:
        folder.chmod(0o000 if locked else 0o755)
    except PermissionError:
        pass


# ══════════════════════════════════════════════════════════════════════════════
#  GESTURE CLASSIFIER  (unchanged public API from original)
# ══════════════════════════════════════════════════════════════════════════════

class GestureClassifier:
    """Classify MediaPipe hand landmarks into gesture names.

    Gestures returned:
        THUMBS_UP  → unlock
        FIST       → lock
        OPEN_PALM  → status
        PEACE      → verify / identity
        POINTING   → select
        UNKNOWN    → unrecognised
    """

    TIP_IDS = [4, 8, 12, 16, 20]

    def classify(self, hand_landmarks) -> str:
        lm      = hand_landmarks.landmark
        fingers = self._fingers_up(lm)
        return self._gesture_name(fingers, lm)

    def _fingers_up(self, lm) -> list:
        tips    = self.TIP_IDS
        fingers = []

        # Thumb: compare tip-x with IP joint-x
        fingers.append(1 if lm[tips[0]].x < lm[tips[0] - 1].x else 0)

        # Index → Pinky: tip-y vs PIP-y
        for i in range(1, 5):
            fingers.append(1 if lm[tips[i]].y < lm[tips[i] - 2].y else 0)

        return fingers

    def _gesture_name(self, fingers: list, lm) -> str:
        total = sum(fingers)

        if total == 0:
            return "FIST"
        if fingers == [1, 0, 0, 0, 0]:
            return "THUMBS_UP"
        if total == 5:
            return "OPEN_PALM"
        if fingers == [0, 1, 1, 0, 0]:
            return "PEACE"
        if fingers == [0, 1, 0, 0, 0]:
            return "POINTING"
        return "UNKNOWN"


# ══════════════════════════════════════════════════════════════════════════════
#  CORE VAULT  (main public interface)
# ══════════════════════════════════════════════════════════════════════════════

class GestureVault:
    """
    Top-level façade for the Secure Gesture Vault.

    Usage:
        vault = GestureVault()
        ok, msg = vault.register("alice", "s3cur3pass")
        ok, msg = vault.login("alice", "s3cur3pass")
        ok, msg = vault.add_folder("/home/alice/Documents")
        vault.lock_folder(folder_id)
        vault.unlock_folder(folder_id)
    """

    GESTURE_HOLD_FRAMES = 20
    COOLDOWN_FRAMES     = 60

    def __init__(self):
        init_db()
        self._session_user: Optional[dict] = None   # logged-in user row as dict
        self._fernet: Optional[Fernet]      = None
        self._hold_count                    = 0
        self._prev_gesture                  = None
        self._cooldown                      = 0
        self.classifier                     = GestureClassifier()
        logger.info("GestureVault started.")

    # ── Properties ────────────────────────────────────────────────────────────

    @property
    def current_user(self) -> Optional[dict]:
        return self._session_user

    @property
    def is_logged_in(self) -> bool:
        return self._session_user is not None

    # ── Auth ──────────────────────────────────────────────────────────────────

    def register(self, username: str, password: str) -> tuple[bool, str]:
        """Register a new user account. Returns (success, message)."""
        username = username.strip()
        if not username or not password:
            return False, "Username and password are required."
        if len(username) < 3:
            return False, "Username must be at least 3 characters."
        if len(password) < 6:
            return False, "Password must be at least 6 characters."

        pw_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()
        now     = _now()

        try:
            with get_db() as conn:
                conn.execute(
                    "INSERT INTO users (username, password_hash, created_at) VALUES (?,?,?)",
                    (username, pw_hash, now),
                )
            self._audit(None, username, "USER_REGISTERED", details=f"New account: {username}")
            logger.info("User registered: %s", username)
            return True, f"Account '{username}' created successfully."
        except sqlite3.IntegrityError:
            return False, f"Username '{username}' is already taken."

    def login(self, username: str, password: str) -> tuple[bool, str]:
        """Authenticate and start a session. Returns (success, message)."""
        username = username.strip()
        with get_db() as conn:
            row = conn.execute(
                "SELECT * FROM users WHERE username = ?", (username,)
            ).fetchone()

        if row is None:
            self._audit(None, username, "LOGIN_FAILED", details="Unknown username")
            return False, "Invalid username or password."

        if not bcrypt.checkpw(password.encode(), row["password_hash"].encode()):
            self._audit(row["id"], username, "LOGIN_FAILED", details="Wrong password")
            return False, "Invalid username or password."

        # Update last_login
        now = _now()
        with get_db() as conn:
            conn.execute(
                "UPDATE users SET last_login = ? WHERE id = ?", (now, row["id"])
            )

        self._session_user = dict(row)
        self._fernet       = get_fernet(row["id"])
        self._hold_count   = 0
        self._prev_gesture = None
        self._cooldown     = 0

        self._audit(row["id"], username, "USER_LOGIN")
        logger.info("User logged in: %s (id=%d)", username, row["id"])
        return True, f"Welcome back, {username}!"

    def logout(self):
        """End the current session."""
        if self._session_user:
            self._audit(
                self._session_user["id"],
                self._session_user["username"],
                "USER_LOGOUT",
            )
            logger.info("User logged out: %s", self._session_user["username"])
        self._session_user = None
        self._fernet       = None

    # ── Folder Management ─────────────────────────────────────────────────────

    def add_folder(self, path_str: str) -> tuple[bool, str]:
        """Add a folder to the current user's vault."""
        if not self.is_logged_in:
            return False, "Not logged in."

        folder = Path(path_str.strip()).expanduser().resolve()
        if not folder.exists():
            return False, f"Path does not exist: {folder}"
        if not folder.is_dir():
            return False, f"Path is not a directory: {folder}"

        user_id = self._session_user["id"]
        now     = _now()

        # Check duplicate
        with get_db() as conn:
            existing = conn.execute(
                "SELECT id FROM protected_folders WHERE user_id=? AND folder_path=?",
                (user_id, str(folder)),
            ).fetchone()
            if existing:
                return False, "This folder is already in your vault."

            conn.execute(
                """INSERT INTO protected_folders
                   (user_id, folder_name, folder_path, status, date_added)
                   VALUES (?,?,?,?,?)""",
                (user_id, folder.name, str(folder), "unlocked", now),
            )
            fid = conn.execute("SELECT last_insert_rowid()").fetchone()[0]

        self._audit(
            user_id,
            self._session_user["username"],
            "FOLDER_ADDED",
            folder_id=fid,
            folder_name=folder.name,
        )
        logger.info("Folder added: %s (id=%d)", folder, fid)
        return True, f"Folder '{folder.name}' added to vault."

    def remove_folder(self, folder_id: int) -> tuple[bool, str]:
        """Remove a folder from the vault (must be unlocked first)."""
        ok, row = self._get_owned_folder(folder_id)
        if not ok:
            return False, row   # row contains error msg here

        if row["status"] == "locked":
            return False, "Unlock the folder before removing it from the vault."

        with get_db() as conn:
            conn.execute(
                "DELETE FROM protected_folders WHERE id=?", (folder_id,)
            )

        self._audit(
            self._session_user["id"],
            self._session_user["username"],
            "FOLDER_REMOVED",
            folder_id=folder_id,
            folder_name=row["folder_name"],
        )
        logger.info("Folder removed from vault: id=%d %s", folder_id, row["folder_name"])
        return True, f"Folder '{row['folder_name']}' removed from vault."

    # ── Lock / Unlock ─────────────────────────────────────────────────────────

    def lock_folder(self, folder_id: int, auth_method: str = "manual") -> tuple[bool, str]:
        """Encrypt and lock a folder."""
        ok, row = self._get_owned_folder(folder_id)
        if not ok:
            return False, row

        if row["status"] == "locked":
            return False, f"'{row['folder_name']}' is already locked."

        folder = Path(row["folder_path"])
        if not folder.exists():
            return False, f"Folder path not found: {folder}"

        n   = encrypt_folder(folder, self._fernet)
        _set_folder_permissions(folder, locked=True)
        now = _now()

        with get_db() as conn:
            conn.execute(
                "UPDATE protected_folders SET status='locked', last_locked=? WHERE id=?",
                (now, folder_id),
            )

        self._audit(
            self._session_user["id"],
            self._session_user["username"],
            "FOLDER_LOCKED",
            folder_id=folder_id,
            folder_name=row["folder_name"],
            auth_method=auth_method,
            details=f"{n} file(s) encrypted",
        )
        logger.info("LOCK: folder_id=%d  files=%d  method=%s", folder_id, n, auth_method)
        return True, f"'{row['folder_name']}' locked. ({n} file(s) encrypted)"

    def unlock_folder(self, folder_id: int, auth_method: str = "manual") -> tuple[bool, str]:
        """Decrypt and unlock a folder."""
        ok, row = self._get_owned_folder(folder_id)
        if not ok:
            return False, row

        if row["status"] == "unlocked":
            return False, f"'{row['folder_name']}' is already unlocked."

        folder = Path(row["folder_path"])
        _set_folder_permissions(folder, locked=False)

        if not folder.exists():
            return False, f"Folder path not found: {folder}"

        n   = decrypt_folder(folder, self._fernet)
        now = _now()

        with get_db() as conn:
            conn.execute(
                "UPDATE protected_folders SET status='unlocked', last_unlocked=? WHERE id=?",
                (now, folder_id),
            )

        self._audit(
            self._session_user["id"],
            self._session_user["username"],
            "FOLDER_UNLOCKED",
            folder_id=folder_id,
            folder_name=row["folder_name"],
            auth_method=auth_method,
            details=f"{n} file(s) decrypted",
        )
        logger.info("UNLOCK: folder_id=%d  files=%d  method=%s", folder_id, n, auth_method)
        return True, f"'{row['folder_name']}' unlocked. ({n} file(s) decrypted)"

    def lock_all(self, auth_method: str = "manual") -> list:
        """Lock every unlocked folder in the vault."""
        return [
            self.lock_folder(f["id"], auth_method)
            for f in self.get_folders()
            if f["status"] == "unlocked"
        ]

    def unlock_all(self, auth_method: str = "manual") -> list:
        """Unlock every locked folder in the vault."""
        return [
            self.unlock_folder(f["id"], auth_method)
            for f in self.get_folders()
            if f["status"] == "locked"
        ]

    # ── Folder Queries ────────────────────────────────────────────────────────

    def get_folders(self) -> list:
        """Return all protected folders for the current user."""
        if not self.is_logged_in:
            return []
        with get_db() as conn:
            rows = conn.execute(
                "SELECT * FROM protected_folders WHERE user_id=? ORDER BY date_added DESC",
                (self._session_user["id"],),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_folder_status(self, folder_id: int) -> dict:
        """Return status dict for a specific folder."""
        ok, row = self._get_owned_folder(folder_id)
        if not ok:
            return {"error": row}
        return dict(row)

    # ── Audit Logs ────────────────────────────────────────────────────────────

    def get_audit_logs(self, limit: int = 50) -> list:
        """Return most recent audit log entries for the current user."""
        if not self.is_logged_in:
            return []
        with get_db() as conn:
            rows = conn.execute(
                """SELECT * FROM audit_logs
                   WHERE user_id=?
                   ORDER BY timestamp DESC LIMIT ?""",
                (self._session_user["id"], limit),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_all_audit_logs(self, limit: int = 100) -> list:
        """Return all audit logs (admin use)."""
        with get_db() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_logs ORDER BY timestamp DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    # ── Gesture Integration ───────────────────────────────────────────────────

    def process_gesture_frame(
        self,
        hand_landmarks,
        target_folder_id: Optional[int] = None,
    ) -> Optional[str]:
        """
        Call once per webcam frame with MediaPipe hand_landmarks.

        Returns the triggered action string if an action fired this frame
        ("LOCKED", "UNLOCKED", "STATUS"), else None.

        target_folder_id: if given, gesture acts on that folder.
                          If None, gesture acts on ALL folders.
        """
        gesture = self.classifier.classify(hand_landmarks)

        if gesture in ("UNKNOWN", "—") or not gesture:
            self._hold_count  = max(self._hold_count - 2, 0)
            self._prev_gesture = None
            return None

        if gesture == self._prev_gesture:
            self._hold_count = min(self._hold_count + 1, self.GESTURE_HOLD_FRAMES)
        else:
            self._hold_count = 0

        self._prev_gesture = gesture

        if self._hold_count < self.GESTURE_HOLD_FRAMES:
            return None

        if self._cooldown > 0:
            self._cooldown -= 1
            return None

        # Trigger action
        self._hold_count = 0
        self._cooldown   = self.COOLDOWN_FRAMES
        return self._dispatch_gesture(gesture, target_folder_id)

    def tick_cooldown(self):
        """Call once per frame (even when no hand detected) to drain cooldown."""
        if self._cooldown > 0:
            self._cooldown -= 1

    @property
    def hold_progress(self) -> float:
        """Fraction 0.0–1.0 showing gesture hold progress."""
        return self._hold_count / self.GESTURE_HOLD_FRAMES

    def _dispatch_gesture(
        self, gesture: str, folder_id: Optional[int]
    ) -> Optional[str]:
        if gesture == "THUMBS_UP":
            if folder_id:
                self.unlock_folder(folder_id, auth_method="gesture")
            else:
                self.unlock_all(auth_method="gesture")
            return "UNLOCKED"

        if gesture == "FIST":
            if folder_id:
                self.lock_folder(folder_id, auth_method="gesture")
            else:
                self.lock_all(auth_method="gesture")
            return "LOCKED"

        if gesture == "OPEN_PALM":
            self._audit(
                self._session_user["id"] if self._session_user else None,
                self._session_user["username"] if self._session_user else "—",
                "GESTURE_STATUS_CHECK",
            )
            return "STATUS"

        return None

    # ── Internal Helpers ──────────────────────────────────────────────────────

    def _get_owned_folder(self, folder_id: int):
        """Return (True, row_dict) or (False, error_msg) for ownership check."""
        if not self.is_logged_in:
            return False, "Not logged in."
        with get_db() as conn:
            row = conn.execute(
                "SELECT * FROM protected_folders WHERE id=?", (folder_id,)
            ).fetchone()
        if row is None:
            return False, f"Folder ID {folder_id} not found."
        if row["user_id"] != self._session_user["id"]:
            return False, "Access denied."
        return True, dict(row)

    def _audit(
        self,
        user_id,
        username: str,
        event_type: str,
        folder_id=None,
        folder_name=None,
        auth_method=None,
        details=None,
    ):
        now = _now()
        with get_db() as conn:
            conn.execute(
                """INSERT INTO audit_logs
                   (user_id, username, event_type, folder_id, folder_name,
                    auth_method, details, timestamp)
                   VALUES (?,?,?,?,?,?,?,?)""",
                (user_id, username, event_type, folder_id, folder_name,
                 auth_method, details, now),
            )


# ── Utility ───────────────────────────────────────────────────────────────────

def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


# ══════════════════════════════════════════════════════════════════════════════
#  QUICK CLI SMOKE-TEST  (python gesture_locker.py)
# ══════════════════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    import tempfile

    print("=" * 55)
    print("  Secure Gesture Vault — Backend Smoke Test")
    print("=" * 55)

    vault = GestureVault()

    # Register + Login
    ok, msg = vault.register("alice", "pass123")
    print(f"Register: {msg}")
    ok, msg = vault.register("alice", "pass123")   # duplicate
    print(f"Duplicate: {msg}")

    ok, msg = vault.login("alice", "pass123")
    print(f"Login: {msg}")

    # Add a temp folder
    tmp = Path(tempfile.mkdtemp())
    (tmp / "secret.txt").write_text("Top secret content")
    (tmp / "data.csv").write_text("a,b\n1,2")

    ok, msg = vault.add_folder(str(tmp))
    print(f"Add folder: {msg}")

    folders = vault.get_folders()
    fid     = folders[0]["id"]
    print(f"Folders in vault: {[f['folder_name'] for f in folders]}")

    # Lock
    ok, msg = vault.lock_folder(fid)
    print(f"Lock: {msg}")

    # Unlock
    ok, msg = vault.unlock_folder(fid)
    print(f"Unlock: {msg}")

    # Audit
    logs = vault.get_audit_logs(limit=10)
    print(f"\nAudit log ({len(logs)} entries):")
    for entry in logs:
        print(f"  [{entry['timestamp']}] {entry['event_type']}  {entry.get('details','')}")

    # Remove
    ok, msg = vault.remove_folder(fid)
    print(f"\nRemove folder: {msg}")

    vault.logout()
    print("\n✅  Smoke test complete.")
    shutil.rmtree(tmp, ignore_errors=True)