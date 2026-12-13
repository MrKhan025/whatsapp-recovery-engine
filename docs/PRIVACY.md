# Privacy Policy & Data Handling — WhatsApp Recovery Engine v3.0

**Effective Version:** 3.0.0  
**Processing Model:** 100% Local & Offline-First

## 1. Zero Cloud Uploads & Zero Telemetry
- WhatsApp Recovery Engine runs entirely on your local device (`127.0.0.1` by default).
- Private conversations, SQLite databases, media files, decryption keys, passphrases, and session tokens are **never** transmitted to external servers, analytics services, or third-party AI APIs.

## 2. Secret Protection & Audit Log Redaction
- Passwords, decryption keys, HMAC signing keys, session tokens, CSRF tokens, and raw private message bodies are never written to audit logs.
- Session tokens are stored in memory only as SHA-256 digests (`LocalSessionManager`).
- All generated reports, exported files, decrypted SQLite copies, and thumbnails are written with owner-only permissions (`0600` files, `0700` report directory).

## 3. Secure Deletion Limitations (Honest Disclosure)
- `EncryptedTempStore.secure_remove()` overwrites temporary encrypted files before unlinking them, which is **best-effort only** on modern SSDs, NVMe drives, Android flash storage (F2FS/ext4), and copy-on-write/journaled filesystems due to wear-leveling and journaling.
- Python's memory model cannot guarantee immediate zeroing of decrypted key material in RAM before garbage collection.
- For sensitive cases, run inside an encrypted OS volume (FileVault, BitLocker, LUKS, or Android File-Based Encryption).
