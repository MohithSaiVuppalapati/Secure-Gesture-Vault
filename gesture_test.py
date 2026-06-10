"""
gesture_test.py
───────────────
Unit-test the GestureClassifier and lock/unlock logic without a webcam.
Run:  python gesture_test.py
"""

import sys
import os
sys.path.insert(0, os.path.dirname(__file__))

from pathlib import Path
from cryptography.fernet import Fernet
import tempfile
import shutil

# ─── Test GestureClassifier ───────────────────────────────────────────────────
print("=" * 50)
print("  Gesture-Controlled File Locker — Tests")
print("=" * 50)

# ── Mock landmark object ──────────────────────────────────────────────────────
class MockLandmark:
    def __init__(self, x, y, z=0):
        self.x = x
        self.y = y
        self.z = z

class MockHandLandmarks:
    def __init__(self, landmarks):
        self.landmark = landmarks

def make_landmarks(positions: dict) -> MockHandLandmarks:
    """Build 21 mock landmarks. positions overrides specific indices."""
    base = [MockLandmark(0.5, 0.5) for _ in range(21)]
    for idx, (x, y) in positions.items():
        base[idx] = MockLandmark(x, y)
    return MockHandLandmarks(base)


# Simulate gesture conditions
# Tip IDs: thumb=4, index=8, middle=12, ring=16, pinky=20
# PIP IDs (used for up/down comparison): 6, 10, 14, 18

FIST_LANDMARKS = make_landmarks({
    4:  (0.6, 0.5),  # thumb tip RIGHT of ip → down
    3:  (0.5, 0.5),  # thumb ip
    8:  (0.5, 0.8),  # index tip BELOW pip → down
    6:  (0.5, 0.6),
    12: (0.5, 0.8),
    10: (0.5, 0.6),
    16: (0.5, 0.8),
    14: (0.5, 0.6),
    20: (0.5, 0.8),
    18: (0.5, 0.6),
})

THUMBS_UP_LANDMARKS = make_landmarks({
    4:  (0.4, 0.5),  # thumb tip LEFT → up
    3:  (0.5, 0.5),
    8:  (0.5, 0.8),  # fingers down
    6:  (0.5, 0.6),
    12: (0.5, 0.8),
    10: (0.5, 0.6),
    16: (0.5, 0.8),
    14: (0.5, 0.6),
    20: (0.5, 0.8),
    18: (0.5, 0.6),
})

OPEN_PALM_LANDMARKS = make_landmarks({
    4:  (0.4, 0.5),  # thumb up
    3:  (0.5, 0.5),
    8:  (0.5, 0.3),  # index up
    6:  (0.5, 0.6),
    12: (0.5, 0.3),  # middle up
    10: (0.5, 0.6),
    16: (0.5, 0.3),  # ring up
    14: (0.5, 0.6),
    20: (0.5, 0.3),  # pinky up
    18: (0.5, 0.6),
})


def test_classifier():
    from gesture_locker import GestureClassifier
    clf = GestureClassifier()

    tests = [
        ("FIST",       FIST_LANDMARKS),
        ("THUMBS_UP",  THUMBS_UP_LANDMARKS),
        ("OPEN_PALM",  OPEN_PALM_LANDMARKS),
    ]

    passed = 0
    for expected, lm in tests:
        result = clf.classify(lm)
        ok = result == expected
        status = "✅ PASS" if ok else f"❌ FAIL (got {result})"
        print(f"  {status}  classify({expected})")
        if ok:
            passed += 1

    print(f"\n  Classifier: {passed}/{len(tests)} passed")
    return passed == len(tests)


# ─── Test Encrypt / Decrypt ───────────────────────────────────────────────────
def test_encryption():
    from gesture_locker import encrypt_folder, decrypt_folder

    with tempfile.TemporaryDirectory() as tmpdir:
        folder = Path(tmpdir)
        # Create test files
        (folder / "a.txt").write_text("Hello, World!")
        (folder / "b.txt").write_text("Sensitive data 1234")

        key    = Fernet.generate_key()
        fernet = Fernet(key)

        n_enc = encrypt_folder(folder, fernet)
        enc_files = list(folder.glob("*.enc"))

        ok1 = n_enc == 2 and len(enc_files) == 2
        print(f"\n  {'✅ PASS' if ok1 else '❌ FAIL'}  encrypt_folder: {n_enc} files encrypted")

        n_dec = decrypt_folder(folder, fernet)
        txt_files = list(folder.glob("*.txt"))
        content_ok = (folder / "a.txt").read_text() == "Hello, World!"

        ok2 = n_dec == 2 and len(txt_files) == 2 and content_ok
        print(f"  {'✅ PASS' if ok2 else '❌ FAIL'}  decrypt_folder: {n_dec} files decrypted, content intact")

        print(f"\n  Encryption: {int(ok1)+int(ok2)}/2 passed")
        return ok1 and ok2


# ─── Test Lock / Unlock State ─────────────────────────────────────────────────
def test_lock_state():
    """Verify the locker transitions states correctly."""
    import json, tempfile
    from unittest.mock import patch, MagicMock
    from pathlib import Path

    print("\n  Testing state transitions...")

    with tempfile.TemporaryDirectory() as tmpdir:
        # Patch paths
        import gesture_locker as gl
        orig_protected = gl.PROTECTED_DIR
        orig_meta      = gl.METADATA_FILE
        orig_key       = gl.KEY_FILE

        gl.PROTECTED_DIR  = Path(tmpdir) / "protected"
        gl.METADATA_FILE  = Path(tmpdir) / ".meta.json"
        gl.KEY_FILE       = Path(tmpdir) / ".key"
        gl.PROTECTED_DIR.mkdir()
        (gl.PROTECTED_DIR / "secret.txt").write_text("classified")

        locker = gl.GestureFileLocker.__new__(gl.GestureFileLocker)
        locker.key    = Fernet.generate_key()
        locker.fernet = Fernet(locker.key)
        locker.locked = False
        locker.last_event = ""
        locker.action_cooldown = 0

        locker.lock()
        ok1 = locker.locked == True
        print(f"  {'✅ PASS' if ok1 else '❌ FAIL'}  lock() sets locked=True")

        locker.unlock()
        ok2 = locker.locked == False
        print(f"  {'✅ PASS' if ok2 else '❌ FAIL'}  unlock() sets locked=False")

        # Restore
        gl.PROTECTED_DIR  = orig_protected
        gl.METADATA_FILE  = orig_meta
        gl.KEY_FILE       = orig_key

        print(f"\n  State transitions: {int(ok1)+int(ok2)}/2 passed")
        return ok1 and ok2


# ─── Run all tests ────────────────────────────────────────────────────────────
if __name__ == "__main__":
    results = []
    print("\n[1] GestureClassifier")
    results.append(test_classifier())

    print("\n[2] Fernet Encryption / Decryption")
    results.append(test_encryption())

    print("\n[3] Lock / Unlock State")
    results.append(test_lock_state())

    total = sum(results)
    print("\n" + "=" * 50)
    print(f"  Overall: {total}/{len(results)} test suites passed")
    print("=" * 50)
    sys.exit(0 if all(results) else 1)
