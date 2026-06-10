"""
gesture_vault_ui.py  —  Secure Gesture Vault  (CustomTkinter GUI)
==================================================================
Part 2 of 2.  Requires gesture_locker.py (backend) in the same folder.

Layout:
  ┌──────────────────────────────────────────────────────┐
  │  AuthFrame    — Login / Register (shown when logged out) │
  ├──────────────────────────────────────────────────────┤
  │  AppFrame     — shown when logged in                     │
  │  ┌──────────────┬───────────────────────────────────┐   │
  │  │  Sidebar     │  Main panel (tabbed)               │   │
  │  │  • user info │  [Vault]  [Camera]  [Audit Log]    │   │
  │  │  • lock-all  │                                    │   │
  │  │  • unlock-all│                                    │   │
  │  │  • logout    │                                    │   │
  │  └──────────────┴───────────────────────────────────┘   │
  └──────────────────────────────────────────────────────┘

Gesture → action mapping (hold for ~20 frames):
  THUMBS_UP  → Unlock selected / all
  FIST       → Lock selected / all
  OPEN_PALM  → Refresh status
  PEACE      → Select next folder (cycles)
  POINTING   → Same as PEACE

Dependencies:
    pip install customtkinter opencv-python mediapipe Pillow
    (gesture_locker.py dependencies: bcrypt cryptography)
"""

from __future__ import annotations

import threading
import tkinter as tk
from tkinter import filedialog, messagebox
from pathlib import Path
from typing import Optional
import time

# ── Third-party ──────────────────────────────────────────────────────────────
try:
    import customtkinter as ctk
except ImportError:
    raise SystemExit("Install customtkinter:  pip install customtkinter")

try:
    import cv2
except ImportError:
    raise SystemExit("Install opencv-python:  pip install opencv-python")

try:
    import mediapipe as mp
except ImportError:
    raise SystemExit("Install mediapipe:  pip install mediapipe")

try:
    from PIL import Image, ImageTk, ImageDraw, ImageFont
except ImportError:
    raise SystemExit("Install Pillow:  pip install Pillow")

# ── Backend ───────────────────────────────────────────────────────────────────
try:
    from gesture_locker import GestureVault
except ImportError:
    raise SystemExit("gesture_locker.py must be in the same directory.")

# ─── Theme constants ──────────────────────────────────────────────────────────
# Deep-navy vault aesthetic: dark backdrop, cyan-teal accents, monospace data
BG_DARK   = "#0D1117"   # near-black
BG_MID    = "#161B22"   # panel background
BG_LIGHT  = "#21262D"   # card / input background
ACCENT    = "#00D9C0"   # teal-cyan — primary action colour
ACCENT2   = "#F78166"   # coral — destructive / lock actions
TEXT_PRI  = "#E6EDF3"   # primary text
TEXT_SEC  = "#8B949E"   # secondary / muted text
GREEN     = "#3FB950"   # locked indicator  (counter-intuitively shown as 'safe lock = green')
AMBER     = "#D29922"   # warning
FONT_MONO = ("Courier New", 11)
FONT_BODY = ("Segoe UI", 12)
FONT_HEAD = ("Segoe UI Semibold", 14)
FONT_BIG  = ("Segoe UI Semibold", 22)

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("dark-blue")


# ══════════════════════════════════════════════════════════════════════════════
#  AUTH FRAME  — Login / Register
# ══════════════════════════════════════════════════════════════════════════════

class AuthFrame(ctk.CTkFrame):
    """Full-screen login / register panel shown before login."""

    def __init__(self, master, vault: GestureVault, on_login_success):
        super().__init__(master, fg_color=BG_DARK)
        self.vault             = vault
        self.on_login_success  = on_login_success
        self._mode             = "login"   # "login" | "register"
        self._build()

    def _build(self):
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(0, weight=1)

        card = ctk.CTkFrame(self, fg_color=BG_MID, corner_radius=16, width=420)
        card.grid(row=0, column=0, padx=20, pady=20)
        card.grid_columnconfigure(0, weight=1)

        # Logo / title block
        logo_lbl = ctk.CTkLabel(
            card,
            text="🔐",
            font=ctk.CTkFont(size=48),
        )
        logo_lbl.grid(row=0, column=0, pady=(36, 4))

        title = ctk.CTkLabel(
            card,
            text="Gesture Vault",
            font=ctk.CTkFont(family="Segoe UI Semibold", size=28),
            text_color=TEXT_PRI,
        )
        title.grid(row=1, column=0, pady=(0, 4))

        subtitle = ctk.CTkLabel(
            card,
            text="Secure your files with your hands",
            font=ctk.CTkFont(family="Segoe UI", size=13),
            text_color=TEXT_SEC,
        )
        subtitle.grid(row=2, column=0, pady=(0, 28))

        # Tab switcher
        self.tab_var = ctk.StringVar(value="login")
        tab_row = ctk.CTkFrame(card, fg_color=BG_LIGHT, corner_radius=8)
        tab_row.grid(row=3, column=0, padx=40, pady=(0, 20), sticky="ew")
        tab_row.grid_columnconfigure((0, 1), weight=1)

        self.login_tab = ctk.CTkButton(
            tab_row, text="Log in", corner_radius=6,
            fg_color=ACCENT, text_color=BG_DARK,
            font=ctk.CTkFont(family="Segoe UI Semibold", size=12),
            command=self._show_login,
        )
        self.login_tab.grid(row=0, column=0, padx=4, pady=4, sticky="ew")

        self.reg_tab = ctk.CTkButton(
            tab_row, text="Create account", corner_radius=6,
            fg_color="transparent", text_color=TEXT_SEC,
            font=ctk.CTkFont(family="Segoe UI", size=12),
            hover_color=BG_MID,
            command=self._show_register,
        )
        self.reg_tab.grid(row=0, column=1, padx=4, pady=4, sticky="ew")

        # Form fields
        form = ctk.CTkFrame(card, fg_color="transparent")
        form.grid(row=4, column=0, padx=40, sticky="ew")
        form.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(form, text="Username", font=ctk.CTkFont(size=12),
                     text_color=TEXT_SEC, anchor="w").grid(row=0, column=0, sticky="w", pady=(0, 4))
        self.user_entry = ctk.CTkEntry(
            form, placeholder_text="Enter username",
            fg_color=BG_LIGHT, border_color=BG_LIGHT,
            text_color=TEXT_PRI, height=40,
        )
        self.user_entry.grid(row=1, column=0, sticky="ew", pady=(0, 12))

        ctk.CTkLabel(form, text="Password", font=ctk.CTkFont(size=12),
                     text_color=TEXT_SEC, anchor="w").grid(row=2, column=0, sticky="w", pady=(0, 4))
        self.pass_entry = ctk.CTkEntry(
            form, placeholder_text="Enter password",
            fg_color=BG_LIGHT, border_color=BG_LIGHT,
            text_color=TEXT_PRI, show="•", height=40,
        )
        self.pass_entry.grid(row=3, column=0, sticky="ew", pady=(0, 12))

        # Confirm password (register only)
        self.confirm_lbl = ctk.CTkLabel(form, text="Confirm password",
                                         font=ctk.CTkFont(size=12),
                                         text_color=TEXT_SEC, anchor="w")
        self.confirm_entry = ctk.CTkEntry(
            form, placeholder_text="Repeat password",
            fg_color=BG_LIGHT, border_color=BG_LIGHT,
            text_color=TEXT_PRI, show="•", height=40,
        )

        # Status label
        self.status_lbl = ctk.CTkLabel(
            form, text="", font=ctk.CTkFont(size=12),
            text_color=ACCENT2, wraplength=320,
        )
        self.status_lbl.grid(row=10, column=0, pady=(0, 8))

        # Submit button
        self.submit_btn = ctk.CTkButton(
            form, text="Log in", height=44, corner_radius=8,
            fg_color=ACCENT, text_color=BG_DARK,
            font=ctk.CTkFont(family="Segoe UI Semibold", size=14),
            hover_color="#00B8A5",
            command=self._submit,
        )
        self.submit_btn.grid(row=11, column=0, sticky="ew", pady=(0, 32))

        # Bind Enter key
        self.pass_entry.bind("<Return>", lambda _: self._submit())
        self.confirm_entry.bind("<Return>", lambda _: self._submit())
        self.user_entry.bind("<Return>", lambda _: self.pass_entry.focus())

        self._form = form

    def _show_login(self):
        self._mode = "login"
        self.login_tab.configure(fg_color=ACCENT, text_color=BG_DARK)
        self.reg_tab.configure(fg_color="transparent", text_color=TEXT_SEC)
        self.confirm_lbl.grid_remove()
        self.confirm_entry.grid_remove()
        self.submit_btn.configure(text="Log in")
        self.status_lbl.configure(text="")

    def _show_register(self):
        self._mode = "register"
        self.reg_tab.configure(fg_color=ACCENT, text_color=BG_DARK)
        self.login_tab.configure(fg_color="transparent", text_color=TEXT_SEC)
        self.confirm_lbl.grid(row=4, column=0, sticky="w", pady=(0, 4), in_=self._form)
        self.confirm_entry.grid(row=5, column=0, sticky="ew", pady=(0, 12), in_=self._form)
        self.submit_btn.configure(text="Create account")
        self.status_lbl.configure(text="")

    def _submit(self):
        username = self.user_entry.get().strip()
        password = self.pass_entry.get()

        if not username or not password:
            self._set_status("Username and password are required.", error=True)
            return

        if self._mode == "register":
            confirm = self.confirm_entry.get()
            if password != confirm:
                self._set_status("Passwords do not match.", error=True)
                return
            ok, msg = self.vault.register(username, password)
            if not ok:
                self._set_status(msg, error=True)
                return
            # Auto-login after register
            self._set_status("Account created! Logging in…", error=False)
            self.after(500, lambda: self._do_login(username, password))
        else:
            self._do_login(username, password)

    def _do_login(self, username, password):
        ok, msg = self.vault.login(username, password)
        if ok:
            self.on_login_success()
        else:
            self._set_status(msg, error=True)

    def _set_status(self, text: str, *, error: bool):
        color = ACCENT2 if error else GREEN
        self.status_lbl.configure(text=text, text_color=color)


# ══════════════════════════════════════════════════════════════════════════════
#  FOLDER CARD  — one row in the vault list
# ══════════════════════════════════════════════════════════════════════════════

class FolderCard(ctk.CTkFrame):
    def __init__(self, master, folder: dict, vault: GestureVault,
                 on_refresh, selected: bool = False):
        super().__init__(
            master,
            fg_color=BG_LIGHT if not selected else "#1C2A3A",
            corner_radius=10,
        )
        self.folder     = folder
        self.vault      = vault
        self.on_refresh = on_refresh
        self._build(selected)

    def _build(self, selected: bool):
        self.grid_columnconfigure(1, weight=1)

        locked = self.folder["status"] == "locked"

        # Status dot
        dot_color = GREEN if locked else AMBER
        dot = ctk.CTkLabel(self, text="●", text_color=dot_color,
                           font=ctk.CTkFont(size=16), width=24)
        dot.grid(row=0, column=0, rowspan=2, padx=(12, 8), pady=12)

        # Folder name + path
        name_lbl = ctk.CTkLabel(
            self, text=self.folder["folder_name"],
            font=ctk.CTkFont(family="Segoe UI Semibold", size=13),
            text_color=TEXT_PRI, anchor="w",
        )
        name_lbl.grid(row=0, column=1, sticky="w", pady=(10, 0))

        path_lbl = ctk.CTkLabel(
            self, text=self.folder["folder_path"],
            font=ctk.CTkFont(family="Courier New", size=10),
            text_color=TEXT_SEC, anchor="w",
        )
        path_lbl.grid(row=1, column=1, sticky="w", pady=(0, 10))

        # Status badge
        badge_color = BG_MID if locked else BG_MID
        badge_text  = "🔒 Locked" if locked else "🔓 Unlocked"
        badge_tc    = GREEN if locked else AMBER
        badge = ctk.CTkLabel(
            self, text=badge_text,
            font=ctk.CTkFont(size=11),
            text_color=badge_tc,
            fg_color=BG_DARK, corner_radius=6,
        )
        badge.grid(row=0, column=2, padx=8, pady=(10, 0))

        # Added date
        date_lbl = ctk.CTkLabel(
            self, text=self.folder.get("date_added", "")[:10],
            font=ctk.CTkFont(size=10),
            text_color=TEXT_SEC,
        )
        date_lbl.grid(row=1, column=2, padx=8, pady=(0, 10))

        # Action buttons
        btn_frame = ctk.CTkFrame(self, fg_color="transparent")
        btn_frame.grid(row=0, column=3, rowspan=2, padx=(0, 12), pady=8)

        if locked:
            ctk.CTkButton(
                btn_frame, text="Unlock", width=80, height=30,
                fg_color=ACCENT, text_color=BG_DARK,
                font=ctk.CTkFont(size=11),
                hover_color="#00B8A5",
                command=self._unlock,
            ).pack(pady=2)
        else:
            ctk.CTkButton(
                btn_frame, text="Lock", width=80, height=30,
                fg_color=ACCENT2, text_color="white",
                font=ctk.CTkFont(size=11),
                hover_color="#D06050",
                command=self._lock,
            ).pack(pady=2)

        ctk.CTkButton(
            btn_frame, text="Remove", width=80, height=30,
            fg_color="transparent", text_color=TEXT_SEC,
            border_width=1, border_color="#3D444D",
            font=ctk.CTkFont(size=11),
            hover_color=BG_DARK,
            command=self._remove,
        ).pack(pady=2)

    def _lock(self):
        ok, msg = self.vault.lock_folder(self.folder["id"])
        self.on_refresh(msg, ok)

    def _unlock(self):
        ok, msg = self.vault.unlock_folder(self.folder["id"])
        self.on_refresh(msg, ok)

    def _remove(self):
        if messagebox.askyesno(
            "Remove folder",
            f"Remove '{self.folder['folder_name']}' from the vault?\n"
            "(Files will not be deleted from disk.)",
        ):
            ok, msg = self.vault.remove_folder(self.folder["id"])
            self.on_refresh(msg, ok)


# ══════════════════════════════════════════════════════════════════════════════
#  VAULT TAB  — folder list + add folder
# ══════════════════════════════════════════════════════════════════════════════

class VaultTab(ctk.CTkFrame):
    def __init__(self, master, vault: GestureVault):
        super().__init__(master, fg_color="transparent")
        self.vault = vault
        self._selected_id: Optional[int] = None
        self._build()
        self.refresh()

    def _build(self):
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)

        # Header row
        hdr = ctk.CTkFrame(self, fg_color="transparent")
        hdr.grid(row=0, column=0, sticky="ew", padx=16, pady=(16, 8))
        hdr.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            hdr, text="Protected Folders",
            font=ctk.CTkFont(family="Segoe UI Semibold", size=18),
            text_color=TEXT_PRI, anchor="w",
        ).grid(row=0, column=0, sticky="w")

        btn_row = ctk.CTkFrame(hdr, fg_color="transparent")
        btn_row.grid(row=0, column=1)

        ctk.CTkButton(
            btn_row, text="+ Add Folder", height=34, width=120,
            fg_color=ACCENT, text_color=BG_DARK,
            font=ctk.CTkFont(family="Segoe UI Semibold", size=12),
            hover_color="#00B8A5",
            command=self._add_folder,
        ).pack(side="left", padx=(0, 8))

        ctk.CTkButton(
            btn_row, text="Lock All", height=34, width=90,
            fg_color=ACCENT2, text_color="white",
            font=ctk.CTkFont(size=12),
            hover_color="#D06050",
            command=self._lock_all,
        ).pack(side="left", padx=(0, 8))

        ctk.CTkButton(
            btn_row, text="Unlock All", height=34, width=90,
            fg_color="transparent", text_color=ACCENT,
            border_width=1, border_color=ACCENT,
            font=ctk.CTkFont(size=12),
            hover_color=BG_LIGHT,
            command=self._unlock_all,
        ).pack(side="left")

        # Status banner
        self.banner = ctk.CTkLabel(
            self, text="", font=ctk.CTkFont(size=12),
            text_color=GREEN, anchor="w",
        )
        self.banner.grid(row=0, column=0, sticky="sw", padx=16, pady=(0, 4))

        # Scrollable folder list
        self.scroll = ctk.CTkScrollableFrame(
            self, fg_color=BG_MID, corner_radius=12,
        )
        self.scroll.grid(row=1, column=0, sticky="nsew", padx=16, pady=(0, 16))
        self.scroll.grid_columnconfigure(0, weight=1)

        # Empty-state label
        self.empty_lbl = ctk.CTkLabel(
            self.scroll,
            text="No folders yet.\nClick '+ Add Folder' to protect a folder.",
            font=ctk.CTkFont(size=13), text_color=TEXT_SEC,
            justify="center",
        )

    def refresh(self, status_msg: str = "", ok: bool = True):
        # Update banner
        if status_msg:
            self.banner.configure(
                text=f"{'✓' if ok else '✗'}  {status_msg}",
                text_color=GREEN if ok else ACCENT2,
            )
            self.after(4000, lambda: self.banner.configure(text=""))

        # Clear cards
        for w in self.scroll.winfo_children():
            w.destroy()

        folders = self.vault.get_folders()
        if not folders:
            self.empty_lbl = ctk.CTkLabel(
                self.scroll,
                text="No folders yet.\nClick '+ Add Folder' to protect a folder.",
                font=ctk.CTkFont(size=13), text_color=TEXT_SEC, justify="center",
            )
            self.empty_lbl.pack(pady=60)
            return

        for i, folder in enumerate(folders):
            selected = (folder["id"] == self._selected_id)
            card = FolderCard(
                self.scroll, folder, self.vault,
                on_refresh=self.refresh,
                selected=selected,
            )
            card.grid(row=i, column=0, sticky="ew", padx=8, pady=4)
            # Click to select
            fid = folder["id"]
            for w in card.winfo_children():
                w.bind("<Button-1>", lambda e, f=fid: self._select(f))
            card.bind("<Button-1>", lambda e, f=fid: self._select(f))

    def _select(self, folder_id: int):
        self._selected_id = folder_id
        self.refresh()

    def get_selected_id(self) -> Optional[int]:
        return self._selected_id

    def _add_folder(self):
        path = filedialog.askdirectory(title="Select folder to protect")
        if path:
            ok, msg = self.vault.add_folder(path)
            self.refresh(msg, ok)

    def _lock_all(self):
        results = self.vault.lock_all()
        if not results:
            self.refresh("All folders already locked.", ok=True)
        else:
            errs = [m for ok, m in results if not ok]
            self.refresh(
                f"Locked {len(results)} folder(s)." if not errs else errs[0],
                ok=not errs,
            )

    def _unlock_all(self):
        results = self.vault.unlock_all()
        if not results:
            self.refresh("All folders already unlocked.", ok=True)
        else:
            errs = [m for ok, m in results if not ok]
            self.refresh(
                f"Unlocked {len(results)} folder(s)." if not errs else errs[0],
                ok=not errs,
            )


# ══════════════════════════════════════════════════════════════════════════════
#  CAMERA TAB  — live feed + gesture overlay
# ══════════════════════════════════════════════════════════════════════════════

class CameraTab(ctk.CTkFrame):
    """Live webcam panel with MediaPipe gesture recognition overlay."""

    # Gesture → label + colour
    GESTURE_INFO = {
        "THUMBS_UP":  ("👍  Unlock",   ACCENT),
        "FIST":       ("✊  Lock",      ACCENT2),
        "OPEN_PALM":  ("🖐  Refresh",   "#C9D1D9"),
        "PEACE":      ("✌️  Select next", ACCENT),
        "POINTING":   ("☝️  Select next", ACCENT),
        "UNKNOWN":    ("—",             TEXT_SEC),
    }

    def __init__(self, master, vault: GestureVault, vault_tab: VaultTab):
        super().__init__(master, fg_color="transparent")
        self.vault      = vault
        self.vault_tab  = vault_tab
        self._running   = False
        self._cap       = None
        self._thread    = None
        self._last_action_msg = ""
        self._action_msg_ts   = 0.0

        self._mp_hands = mp.solutions.hands
        self._mp_draw  = mp.solutions.drawing_utils
        self._hands    = self._mp_hands.Hands(
            max_num_hands=1,
            min_detection_confidence=0.7,
            min_tracking_confidence=0.6,
        )
        self._build()

    def _build(self):
        self.grid_columnconfigure(0, weight=3)
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        # ── Camera feed panel ─────────────────────────────────────────────────
        cam_panel = ctk.CTkFrame(self, fg_color=BG_MID, corner_radius=12)
        cam_panel.grid(row=0, column=0, padx=(16, 8), pady=16, sticky="nsew")
        cam_panel.grid_rowconfigure(1, weight=1)
        cam_panel.grid_columnconfigure(0, weight=1)

        cam_hdr = ctk.CTkFrame(cam_panel, fg_color="transparent")
        cam_hdr.grid(row=0, column=0, sticky="ew", padx=12, pady=(12, 4))
        cam_hdr.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            cam_hdr, text="Gesture Camera",
            font=ctk.CTkFont(family="Segoe UI Semibold", size=16),
            text_color=TEXT_PRI, anchor="w",
        ).grid(row=0, column=0, sticky="w")

        self.cam_toggle = ctk.CTkButton(
            cam_hdr, text="▶  Start Camera", width=140, height=32,
            fg_color=ACCENT, text_color=BG_DARK,
            font=ctk.CTkFont(family="Segoe UI Semibold", size=12),
            hover_color="#00B8A5",
            command=self._toggle_camera,
        )
        self.cam_toggle.grid(row=0, column=1)

        # Video canvas
        self.canvas = tk.Canvas(
            cam_panel, bg="#0D1117", highlightthickness=0,
            width=540, height=400,
        )
        self.canvas.grid(row=1, column=0, padx=12, pady=(4, 12), sticky="nsew")

        # Placeholder text on canvas
        self._draw_placeholder()

        # ── Gesture info panel ────────────────────────────────────────────────
        info_panel = ctk.CTkFrame(self, fg_color=BG_MID, corner_radius=12)
        info_panel.grid(row=0, column=1, padx=(0, 16), pady=16, sticky="nsew")
        info_panel.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            info_panel, text="Gesture Control",
            font=ctk.CTkFont(family="Segoe UI Semibold", size=14),
            text_color=TEXT_PRI,
        ).pack(padx=12, pady=(16, 4))

        # Current gesture display
        gesture_card = ctk.CTkFrame(info_panel, fg_color=BG_DARK, corner_radius=8)
        gesture_card.pack(padx=12, pady=8, fill="x")

        ctk.CTkLabel(
            gesture_card, text="Detected", font=ctk.CTkFont(size=10),
            text_color=TEXT_SEC,
        ).pack(pady=(8, 0))

        self.gesture_lbl = ctk.CTkLabel(
            gesture_card, text="—",
            font=ctk.CTkFont(family="Segoe UI Semibold", size=20),
            text_color=TEXT_SEC,
        )
        self.gesture_lbl.pack(pady=(0, 8))

        # Hold progress bar
        ctk.CTkLabel(
            info_panel, text="Hold progress",
            font=ctk.CTkFont(size=10), text_color=TEXT_SEC,
        ).pack(padx=12, anchor="w")

        self.hold_bar = ctk.CTkProgressBar(
            info_panel, width=160, height=10,
            progress_color=ACCENT, fg_color=BG_LIGHT,
        )
        self.hold_bar.set(0)
        self.hold_bar.pack(padx=12, pady=(2, 12), fill="x")

        # Last action
        action_card = ctk.CTkFrame(info_panel, fg_color=BG_DARK, corner_radius=8)
        action_card.pack(padx=12, pady=4, fill="x")

        ctk.CTkLabel(
            action_card, text="Last action",
            font=ctk.CTkFont(size=10), text_color=TEXT_SEC,
        ).pack(pady=(8, 0))

        self.action_lbl = ctk.CTkLabel(
            action_card, text="—",
            font=ctk.CTkFont(size=12), text_color=TEXT_SEC,
            wraplength=160, justify="center",
        )
        self.action_lbl.pack(pady=(0, 8), padx=8)

        # Target folder
        ctk.CTkLabel(
            info_panel, text="Target",
            font=ctk.CTkFont(size=10), text_color=TEXT_SEC, anchor="w",
        ).pack(padx=12, anchor="w", pady=(8, 0))

        self.target_lbl = ctk.CTkLabel(
            info_panel, text="All folders",
            font=ctk.CTkFont(size=11), text_color=ACCENT,
            wraplength=160, justify="left",
        )
        self.target_lbl.pack(padx=12, anchor="w", pady=(0, 8))

        # Separator + gesture guide
        ctk.CTkFrame(info_panel, height=1, fg_color=BG_LIGHT).pack(
            padx=12, pady=8, fill="x"
        )

        ctk.CTkLabel(
            info_panel, text="Gesture Guide",
            font=ctk.CTkFont(family="Segoe UI Semibold", size=12),
            text_color=TEXT_PRI,
        ).pack(padx=12, anchor="w", pady=(0, 4))

        guide_data = [
            ("👍", "Thumbs Up", "Unlock"),
            ("✊", "Fist",      "Lock"),
            ("🖐", "Open Palm", "Refresh"),
            ("✌️", "Peace",     "Next folder"),
        ]
        for emoji, name, action in guide_data:
            row = ctk.CTkFrame(info_panel, fg_color="transparent")
            row.pack(padx=12, fill="x", pady=1)
            ctk.CTkLabel(row, text=emoji, font=ctk.CTkFont(size=14), width=24).pack(side="left")
            ctk.CTkLabel(
                row, text=name, font=ctk.CTkFont(size=11), text_color=TEXT_SEC, anchor="w"
            ).pack(side="left", padx=4)
            ctk.CTkLabel(
                row, text=action, font=ctk.CTkFont(size=11), text_color=ACCENT, anchor="e"
            ).pack(side="right")

    def _draw_placeholder(self):
        self.canvas.delete("all")
        w, h = 540, 400
        self.canvas.create_text(
            w // 2, h // 2 - 24,
            text="📷",
            font=("Segoe UI", 42),
            fill=TEXT_SEC,
        )
        self.canvas.create_text(
            w // 2, h // 2 + 24,
            text="Click 'Start Camera' to begin gesture control",
            font=("Segoe UI", 13),
            fill=TEXT_SEC,
        )

    def _toggle_camera(self):
        if self._running:
            self._stop_camera()
        else:
            self._start_camera()

    def _start_camera(self):
        self._cap = cv2.VideoCapture(0)
        if not self._cap.isOpened():
            messagebox.showerror("Camera", "Could not open webcam.")
            return
        self._running = True
        self.cam_toggle.configure(text="⏹  Stop Camera", fg_color=ACCENT2, hover_color="#D06050")
        self._thread = threading.Thread(target=self._camera_loop, daemon=True)
        self._thread.start()

    def _stop_camera(self):
        self._running = False
        if self._cap:
            self._cap.release()
            self._cap = None
        self.cam_toggle.configure(text="▶  Start Camera", fg_color=ACCENT, hover_color="#00B8A5")
        self.after(200, self._draw_placeholder)
        self.gesture_lbl.configure(text="—", text_color=TEXT_SEC)
        self.hold_bar.set(0)

    def _camera_loop(self):
        """Runs in a background thread — never touches Tkinter widgets directly."""
        while self._running and self._cap and self._cap.isOpened():
            ret, frame = self._cap.read()
            if not ret:
                break

            frame = cv2.flip(frame, 1)
            rgb   = cv2.cvtColor(frame, cv2.COLOR_BGR2RGB)
            res   = self._hands.process(rgb)

            gesture     = None
            hold_prog   = 0.0
            action_fired = None

            if res.multi_hand_landmarks:
                for hand_lm in res.multi_hand_landmarks:
                    self._mp_draw.draw_landmarks(
                        frame, hand_lm, self._mp_hands.HAND_CONNECTIONS,
                        self._mp_draw.DrawingSpec(color=(0, 217, 192), thickness=2, circle_radius=3),
                        self._mp_draw.DrawingSpec(color=(0, 140, 120), thickness=2),
                    )
                    hand_lm0 = res.multi_hand_landmarks[0]
                    gesture  = self.vault.classifier.classify(hand_lm0)

                    target_id   = self.vault_tab.get_selected_id()
                    action_fired = self.vault.process_gesture_frame(hand_lm0, target_id)

                    # Handle PEACE / POINTING → cycle folder selection
                    if gesture in ("PEACE", "POINTING") and self.vault.hold_progress >= 1.0:
                        self._cycle_selection()

                    hold_prog = self.vault.hold_progress
            else:
                self.vault.tick_cooldown()

            # Overlay: gesture label + hold bar on frame
            if gesture and gesture != "UNKNOWN":
                info = self.GESTURE_INFO.get(gesture, ("—", TEXT_SEC))
                label_text = info[0]
                cv2.putText(
                    frame, label_text,
                    (12, 36), cv2.FONT_HERSHEY_SIMPLEX, 0.9,
                    (0, 217, 192), 2, cv2.LINE_AA,
                )
                # Hold progress bar on frame
                bar_w = int(hold_prog * 200)
                cv2.rectangle(frame, (12, 50), (212, 62), (33, 38, 45), -1)
                cv2.rectangle(frame, (12, 50), (12 + bar_w, 62), (0, 217, 192), -1)

            # Convert to PhotoImage and schedule UI update
            img = Image.fromarray(cv2.cvtColor(frame, cv2.COLOR_BGR2RGB))
            self.after(0, self._update_ui, img, gesture, hold_prog, action_fired)

        self.after(0, self._draw_placeholder)

    def _update_ui(self, img, gesture: Optional[str], hold_prog: float,
                   action_fired: Optional[str]):
        """Called on the main thread via after()."""
        if not self._running:
            return

        # Resize to fit canvas
        cw = self.canvas.winfo_width()  or 540
        ch = self.canvas.winfo_height() or 400
        img_resized = img.resize((cw, ch), Image.LANCZOS)
        photo = ImageTk.PhotoImage(img_resized)
        self.canvas.create_image(0, 0, anchor="nw", image=photo)
        self.canvas._photo = photo   # prevent GC

        # Gesture label
        if gesture:
            info = self.GESTURE_INFO.get(gesture, ("—", TEXT_SEC))
            self.gesture_lbl.configure(text=info[0], text_color=info[1])
        else:
            self.gesture_lbl.configure(text="—", text_color=TEXT_SEC)

        # Hold bar
        self.hold_bar.set(hold_prog)

        # Action banner
        if action_fired:
            self._last_action_msg = action_fired
            self._action_msg_ts   = time.time()
            self.vault_tab.refresh()

        if self._last_action_msg and (time.time() - self._action_msg_ts) < 3.0:
            self.action_lbl.configure(
                text=self._last_action_msg,
                text_color=GREEN if self._last_action_msg != "LOCKED" else ACCENT2,
            )
        else:
            self._last_action_msg = ""
            self.action_lbl.configure(text="—", text_color=TEXT_SEC)

        # Target label
        sid = self.vault_tab.get_selected_id()
        if sid:
            folders = self.vault.get_folders()
            match   = next((f for f in folders if f["id"] == sid), None)
            self.target_lbl.configure(
                text=match["folder_name"] if match else "All folders"
            )
        else:
            self.target_lbl.configure(text="All folders")

    def _cycle_selection(self):
        """Select next folder in the list (called from camera thread via after)."""
        def _do():
            folders = self.vault.get_folders()
            if not folders:
                return
            ids     = [f["id"] for f in folders]
            cur     = self.vault_tab.get_selected_id()
            if cur is None or cur not in ids:
                self.vault_tab._selected_id = ids[0]
            else:
                idx = ids.index(cur)
                self.vault_tab._selected_id = ids[(idx + 1) % len(ids)]
            self.vault_tab.refresh()
        self.after(0, _do)

    def on_leave(self):
        """Call when navigating away from this tab."""
        if self._running:
            self._stop_camera()


# ══════════════════════════════════════════════════════════════════════════════
#  AUDIT TAB  — event log viewer
# ══════════════════════════════════════════════════════════════════════════════

EVENT_COLORS = {
    "USER_LOGIN":         ACCENT,
    "USER_LOGOUT":        TEXT_SEC,
    "USER_REGISTERED":    GREEN,
    "LOGIN_FAILED":       ACCENT2,
    "FOLDER_LOCKED":      ACCENT2,
    "FOLDER_UNLOCKED":    GREEN,
    "FOLDER_ADDED":       ACCENT,
    "FOLDER_REMOVED":     AMBER,
    "GESTURE_STATUS_CHECK": TEXT_SEC,
}

class AuditTab(ctk.CTkFrame):
    def __init__(self, master, vault: GestureVault):
        super().__init__(master, fg_color="transparent")
        self.vault = vault
        self._build()
        self.refresh()

    def _build(self):
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)

        hdr = ctk.CTkFrame(self, fg_color="transparent")
        hdr.grid(row=0, column=0, sticky="ew", padx=16, pady=(16, 8))
        hdr.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            hdr, text="Audit Log",
            font=ctk.CTkFont(family="Segoe UI Semibold", size=18),
            text_color=TEXT_PRI, anchor="w",
        ).grid(row=0, column=0, sticky="w")

        ctk.CTkButton(
            hdr, text="⟳  Refresh", width=100, height=32,
            fg_color=BG_LIGHT, text_color=TEXT_SEC,
            border_width=1, border_color="#3D444D",
            font=ctk.CTkFont(size=12),
            hover_color=BG_MID,
            command=self.refresh,
        ).grid(row=0, column=1)

        self.scroll = ctk.CTkScrollableFrame(
            self, fg_color=BG_MID, corner_radius=12,
        )
        self.scroll.grid(row=1, column=0, sticky="nsew", padx=16, pady=(0, 16))
        self.scroll.grid_columnconfigure(0, weight=1)

    def refresh(self):
        for w in self.scroll.winfo_children():
            w.destroy()

        logs = self.vault.get_audit_logs(limit=100)
        if not logs:
            ctk.CTkLabel(
                self.scroll, text="No events recorded yet.",
                font=ctk.CTkFont(size=13), text_color=TEXT_SEC,
            ).pack(pady=40)
            return

        # Column headers
        hdr = ctk.CTkFrame(self.scroll, fg_color="transparent")
        hdr.pack(fill="x", padx=8, pady=(8, 4))
        for col, w in [("Timestamp", 160), ("Event", 200), ("Folder", 160), ("Auth", 90), ("Details", 0)]:
            ctk.CTkLabel(
                hdr, text=col, width=w,
                font=ctk.CTkFont(family="Segoe UI Semibold", size=11),
                text_color=TEXT_SEC, anchor="w",
            ).pack(side="left", padx=4)

        ctk.CTkFrame(self.scroll, height=1, fg_color=BG_LIGHT).pack(fill="x", padx=8, pady=2)

        for entry in logs:
            row = ctk.CTkFrame(self.scroll, fg_color="transparent", corner_radius=4)
            row.pack(fill="x", padx=8, pady=1)
            row.bind("<Enter>", lambda e, r=row: r.configure(fg_color=BG_LIGHT))
            row.bind("<Leave>", lambda e, r=row: r.configure(fg_color="transparent"))

            ev_color = EVENT_COLORS.get(entry.get("event_type", ""), TEXT_SEC)

            for text, w, color in [
                (entry.get("timestamp", "")[:19],        160, TEXT_SEC),
                (entry.get("event_type", ""),             200, ev_color),
                (entry.get("folder_name") or "—",        160, TEXT_PRI),
                (entry.get("auth_method") or "—",         90, TEXT_SEC),
                (entry.get("details") or "—",              0, TEXT_SEC),
            ]:
                ctk.CTkLabel(
                    row, text=text, width=w,
                    font=ctk.CTkFont(family="Courier New", size=10),
                    text_color=color, anchor="w",
                ).pack(side="left", padx=4, pady=3)


# ══════════════════════════════════════════════════════════════════════════════
#  MAIN APP FRAME  — shown after login
# ══════════════════════════════════════════════════════════════════════════════

class AppFrame(ctk.CTkFrame):
    def __init__(self, master, vault: GestureVault, on_logout):
        super().__init__(master, fg_color=BG_DARK)
        self.vault     = vault
        self.on_logout = on_logout
        self._build()

    def _build(self):
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        # ── Sidebar ──────────────────────────────────────────────────────────
        sidebar = ctk.CTkFrame(self, fg_color=BG_MID, width=200, corner_radius=0)
        sidebar.grid(row=0, column=0, sticky="nsew")
        sidebar.grid_propagate(False)
        sidebar.grid_rowconfigure(5, weight=1)

        # App name
        ctk.CTkLabel(
            sidebar, text="🔐 Vault",
            font=ctk.CTkFont(family="Segoe UI Semibold", size=20),
            text_color=TEXT_PRI,
        ).grid(row=0, column=0, pady=(24, 4), padx=16, sticky="w")

        ctk.CTkLabel(
            sidebar, text="Gesture File Vault",
            font=ctk.CTkFont(size=10), text_color=TEXT_SEC,
        ).grid(row=1, column=0, padx=16, sticky="w")

        ctk.CTkFrame(sidebar, height=1, fg_color=BG_LIGHT).grid(
            row=2, column=0, sticky="ew", padx=12, pady=12
        )

        # User info
        user = self.vault.current_user
        ctk.CTkLabel(
            sidebar, text="Signed in as",
            font=ctk.CTkFont(size=10), text_color=TEXT_SEC,
        ).grid(row=3, column=0, padx=16, sticky="w")
        ctk.CTkLabel(
            sidebar,
            text=user["username"] if user else "",
            font=ctk.CTkFont(family="Segoe UI Semibold", size=13),
            text_color=ACCENT,
        ).grid(row=4, column=0, padx=16, sticky="w", pady=(0, 16))

        # Nav buttons
        nav_frame = ctk.CTkFrame(sidebar, fg_color="transparent")
        nav_frame.grid(row=5, column=0, sticky="new", padx=8)
        nav_frame.grid_columnconfigure(0, weight=1)

        self._nav_btns = {}
        nav_items = [
            ("vault",  "🗂  Vault"),
            ("camera", "📷  Camera"),
            ("audit",  "📋  Audit Log"),
        ]
        for i, (key, label) in enumerate(nav_items):
            btn = ctk.CTkButton(
                nav_frame, text=label,
                anchor="w", height=36, corner_radius=6,
                fg_color="transparent", text_color=TEXT_SEC,
                font=ctk.CTkFont(size=12),
                hover_color=BG_LIGHT,
                command=lambda k=key: self._nav(k),
            )
            btn.grid(row=i, column=0, sticky="ew", pady=2)
            self._nav_btns[key] = btn

        # Logout
        ctk.CTkButton(
            sidebar, text="⎋  Log out",
            anchor="w", height=36, corner_radius=6,
            fg_color="transparent", text_color=TEXT_SEC,
            font=ctk.CTkFont(size=12),
            hover_color=BG_LIGHT,
            command=self._logout,
        ).grid(row=8, column=0, padx=8, pady=(0, 20), sticky="sew")
        sidebar.grid_rowconfigure(8, weight=0)

        # ── Main content area ─────────────────────────────────────────────────
        self.main = ctk.CTkFrame(self, fg_color=BG_DARK, corner_radius=0)
        self.main.grid(row=0, column=1, sticky="nsew")
        self.main.grid_columnconfigure(0, weight=1)
        self.main.grid_rowconfigure(0, weight=1)

        # Build tabs
        self.vault_tab  = VaultTab(self.main, self.vault)
        self.camera_tab = CameraTab(self.main, self.vault, self.vault_tab)
        self.audit_tab  = AuditTab(self.main, self.vault)

        self._active_tab = None
        self._nav("vault")

    def _nav(self, key: str):
        # Stop camera if leaving camera tab
        if self._active_tab == "camera" and key != "camera":
            self.camera_tab.on_leave()

        # Refresh audit when navigating to it
        if key == "audit":
            self.audit_tab.refresh()

        # Unpack all
        for tab in (self.vault_tab, self.camera_tab, self.audit_tab):
            tab.grid_forget()

        # Pack active
        tab_map = {
            "vault":  self.vault_tab,
            "camera": self.camera_tab,
            "audit":  self.audit_tab,
        }
        tab_map[key].grid(row=0, column=0, sticky="nsew")
        self._active_tab = key

        # Update nav button colours
        for k, btn in self._nav_btns.items():
            if k == key:
                btn.configure(fg_color=BG_LIGHT, text_color=TEXT_PRI)
            else:
                btn.configure(fg_color="transparent", text_color=TEXT_SEC)

    def _logout(self):
        self.camera_tab.on_leave()
        self.vault.logout()
        self.on_logout()


# ══════════════════════════════════════════════════════════════════════════════
#  ROOT APP WINDOW
# ══════════════════════════════════════════════════════════════════════════════

class GestureVaultApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.vault = GestureVault()

        self.title("Gesture Vault")
        self.geometry("1080x680")
        self.minsize(900, 600)
        self.configure(fg_color=BG_DARK)

        self.grid_rowconfigure(0, weight=1)
        self.grid_columnconfigure(0, weight=1)

        self._current_frame: Optional[ctk.CTkFrame] = None
        self._show_auth()

    def _show_auth(self):
        self._clear()
        frame = AuthFrame(self, self.vault, on_login_success=self._show_app)
        frame.grid(row=0, column=0, sticky="nsew")
        self._current_frame = frame

    def _show_app(self):
        self._clear()
        frame = AppFrame(self, self.vault, on_logout=self._show_auth)
        frame.grid(row=0, column=0, sticky="nsew")
        self._current_frame = frame

    def _clear(self):
        if self._current_frame:
            self._current_frame.destroy()
            self._current_frame = None

    def on_closing(self):
        """Gracefully stop camera and lock all on exit."""
        if self.vault.is_logged_in:
            if messagebox.askyesno(
                "Exit",
                "Lock all folders before exiting?",
                default="yes",
            ):
                self.vault.lock_all(auth_method="app_exit")
            self.vault.logout()
        self.destroy()


# ── Entry point ───────────────────────────────────────────────────────────────

def main():
    app = GestureVaultApp()
    app.protocol("WM_DELETE_WINDOW", app.on_closing)
    app.mainloop()


if __name__ == "__main__":
    main()