# 🔐 Gesture-Controlled File Locker

A beginner-friendly cybersecurity project that uses **computer vision** and **hand gesture recognition** to lock and unlock sensitive files — no passwords required.

---

## 🎯 What It Does

| Gesture | Action |
|---------|--------|
| 👍 **Thumbs Up** | **UNLOCK** — decrypts files and restores folder permissions |
| ✊ **Closed Fist** | **LOCK** — encrypts all files with Fernet symmetric encryption and restricts folder permissions |
| ✋ **Open Palm** | **STATUS** — logs and displays the current security state |

---

## 🛡️ Cybersecurity Concepts Demonstrated

| Concept | How It's Shown |
|---------|----------------|
| **Authentication** | Gesture recognition replaces traditional passwords |
| **Access Control** | OS-level folder permission changes (chmod 0o000 / 0o755) |
| **Data Protection** | Fernet symmetric encryption of file contents |
| **Security Auditing** | Timestamped log of every lock/unlock event in `security_audit.log` |
| **Key Management** | Encryption key stored separately with restricted permissions (0o600) |

---

## 🗂️ Project Structure

```
gesture_file_locker/
├── gesture_locker.py        ← Main application (run this)
├── gesture_test.py          ← Unit tests (no webcam needed)
├── requirements.txt         ← Python dependencies
├── README.md                ← This file
│
├── protected_folder/        ← Auto-created; demo sensitive files live here
│   ├── secret_notes.txt
│   ├── credentials.txt
│   └── research_data.csv
│
├── .secret.key              ← Auto-generated Fernet key (DO NOT share)
├── .lock_metadata.json      ← Persists lock state across sessions
└── security_audit.log       ← Append-only audit trail
```

---

## ⚡ Quick Start

### 1. Install dependencies

```bash
pip install -r requirements.txt
```

> Python 3.10+ recommended.

### 2. Run the application

```bash
python gesture_locker.py
```

A window will open showing the live webcam feed. Your hand skeleton will be drawn in real time.

### 3. Use gestures

- Hold a gesture **steady for ~20 frames** (about 0.7 seconds at 30 fps) to trigger an action.
- A **progress bar** at the bottom of the video feed shows how long the gesture has been held.
- Press **Q** or **Esc** to quit.

### 4. Run tests (no webcam required)

```bash
python gesture_test.py
```

---

## 🔧 Configuration

All tunable constants are at the top of `gesture_locker.py`:

| Constant | Default | Purpose |
|----------|---------|---------|
| `GESTURE_HOLD_FRAMES` | `20` | Frames to hold before action fires |
| `CONFIDENCE_THRESHOLD` | `0.75` | MediaPipe detection confidence |
| `PROTECTED_DIR` | `./protected_folder` | Folder being protected |

---

## 🔍 How Gesture Detection Works

```
Webcam Frame
     │
     ▼
MediaPipe Hands  ──► 21 landmark (x,y,z) points per hand
     │
     ▼
GestureClassifier
  • Checks finger tip position vs PIP/IP joints
  • All fingers down?         → FIST
  • Only thumb extended?      → THUMBS_UP
  • All 5 fingers extended?   → OPEN_PALM
     │
     ▼
Stability Buffer (20 frames)
     │
     ▼
Action: lock() / unlock() / status()
```

---

## 🔑 How Encryption Works

```
LOCK:
  plaintext file → Fernet.encrypt(key) → .enc file → original deleted
  folder permissions → chmod(0o000)

UNLOCK:
  folder permissions → chmod(0o755)
  .enc file → Fernet.decrypt(key) → plaintext file → .enc deleted
```

The Fernet key is stored in `.secret.key` with `600` permissions (only the owner can read it). **Losing this file means permanently losing access to encrypted files.**

---

## 📋 Sample Audit Log

```
2025-08-14 10:23:01 | INFO     | GestureFileLocker initialised. Folder locked=False
2025-08-14 10:23:14 | INFO     | LOCK executed. 3 file(s) encrypted.
2025-08-14 10:23:41 | INFO     | UNLOCK executed. 3 file(s) decrypted.
2025-08-14 10:24:02 | INFO     | STATUS checked: UNLOCKED
2025-08-14 10:24:15 | INFO     | Session ended.
```

---

## 🚀 Extension Ideas

- **Multi-gesture password** — require a sequence of gestures (e.g., Palm → Fist → Thumbs Up)
- **Face recognition layer** — add a second factor with `face_recognition` library
- **Email alerts** — send an email when a lock/unlock event occurs
- **Multiple folders** — map different gestures to different protected zones
- **Wrong-gesture lockout** — temporarily block access after N failed attempts

---

## 📚 Dependencies

| Library | Purpose |
|---------|---------|
| `opencv-python` | Webcam capture and UI rendering |
| `mediapipe` | Hand landmark detection |
| `cryptography` | Fernet symmetric encryption |
| `numpy` | Array operations on video frames |

---

## ⚠️ Limitations

- Folder permission changes may require elevated privileges on some systems.
- Gesture detection accuracy varies with lighting conditions; ensure good lighting.
- The system protects against casual access, not a determined attacker with direct filesystem access.
- For production use, store the encryption key in a hardware security module (HSM) or OS keystore.

---

*Built with Python, OpenCV, MediaPipe, and Cryptography for educational purposes.*
