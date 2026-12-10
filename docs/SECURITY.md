# Security and privacy

- Use only data you own or are explicitly authorised to inspect.
- The API binds to loopback; non-loopback binds need `--allow-remote` and then **always** require a token. Docker publishes to `127.0.0.1` only.
- Scanning and preview do not modify source files. Previews are limited to media from the latest scan; only images/audio/video render inline, everything else downloads, and responses carry a sandboxing CSP.
- Export is limited to media from the latest scan, refuses source-tree/system/symlink destinations, never overwrites, copies with exclusive no-follow creation and verifies SHA-256 + SHA-512.
- Symbolic links are skipped.
- ADB access is read-only: `adb devices -l`, allow-listed `getprop` keys and `df` on an authorised device. No `pull`, no root, no private app data.
- No cloud sync, telemetry, account passwords, OTPs or WhatsApp login.
- Reports and decrypted databases are written owner-only (`0600`) but still contain personal data and full paths — treat them as sensitive.
- CSV exports prefix formula-like cells with `'`; use the JSON export for byte-exact text.

Do not expose this dashboard to untrusted networks. Do not upload private backups to unknown services.
