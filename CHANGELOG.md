# Changelog

All notable changes to **WhatsApp Recovery Engine** are documented in this file.

## [2.1.0] — 2026-12-09 (Security release)

Full findings, CWE mapping and evidence: [`docs/SECURITY-AUDIT-2026-12.md`](docs/SECURITY-AUDIT-2026-12.md).

### Security — dependencies
- Removed the upper caps that made every patched release uninstallable (`cryptography<45`, `Pillow<12`, `reportlab<5`) and raised floors: `reportlab>=5.1.3`, `Pillow>=13.0.0`, `cryptography>=50.0.0`, `fastapi>=0.137.2`, `starlette>=1.3.1`, `uvicorn>=0.49.0`, `h11>=0.16.0`.
- `cryptography`, `Pillow` and `pydantic` are now real runtime requirements (a plain `pip install -r requirements.txt` previously could not decrypt or thumbnail).
- **Python 3.11+ is now required** (Pillow 13 dropped 3.10, which reached end-of-life in October 2026).

### Security — code
- **Authentication/CSRF:** CSRF check no longer skipped when the header is missing; `/api/auth/policy` and `/api/auth/session` are no longer an unauthenticated switch/mint; TTL clamped, sessions capped and stored as digests; enforcement now covers *every* `/api/*` route via a single middleware (v2.0 covered 3 of ~25).
- **Network exposure:** Host allow-list (DNS rebinding), same-origin + `Sec-Fetch-Site` checks, JSON-only bodies, CSP / `X-Frame-Options` / `nosniff` headers. `serve` refuses non-loopback binds without `--allow-remote` (the documented gate did not exist), which forces token auth.
- **CSV formula injection** neutralised in chat export and file inventory.
- **SVG thumbnail markup injection** via file names fixed; Pillow restricted to JPEG/PNG/GIF/WEBP/BMP; decompression-bomb limits; collision-free thumbnail names.
- **Decryptor:** bounded zlib inflation and input size, API can no longer name a file as "the key", output created `0600`.
- **Exports:** destination symlink/system-path checks that actually work, exclusive `O_EXCL|O_NOFOLLOW` copy, mtime preserved, unambiguous `json-v2` manifest (legacy certificates still verify).
- Reports, decrypted DBs, exports and thumbnails are owner-only; report directory is `0700`.
- `EncryptedTempStore` now uses AES-256-GCM instead of a home-made HMAC/XOR stream cipher.
- SQLite opened with `trusted_schema=OFF` (+ defensive mode on 3.12).
- ADB device serials validated before being passed to `adb -s`.
- CI: official checkout without persisted token, blocking `pip-audit`/Bandit, weekly schedule; Docker image runs read-only with a healthcheck and explicit remote opt-in.

### Added
- `python main.py verify-certificate <json> [--key KEY]` and `POST /api/verify/certificate`: independently re-verify manifest digests, HMAC signature and exported files.
- `python main.py security-audit --strict`: offline installed-version floor check (non-zero exit on findings).
- `python main.py serve --allow-remote` with printed bootstrap access token.
- Chat PDF export now writes **every** record with wrapping (v2.0 silently truncated at 200 records / 110 chars).
- 40 regression tests in `tests/test_security_hardening.py`.

### Changed
- Signing keys shorter than 16 bytes are rejected.
- CSV exports prefix formula-like cells with `'`; the JSON export keeps the exact original text and SHA-256.

## [2.0.0] — 2025-02-26 (Branch: `feature/v2-advanced-recovery`)

### Added
- **Advanced Recovery Engine (`wtk/engine.py`, `wtk/verification.py`):**
  - Multi-backup comparison, SQLite database message diffing, duplicate message detection, message timeline reconstruction, conversation gap analysis, recovery session management, pre-export dry-run preview (`preview_recovery_operation`), and dual-hash (`SHA-256` + `SHA-512`) post-copy verification.
- **Advanced Media Recovery (`wtk/media_engine.py`, `wtk/chat_analyzer.py`):**
  - Full 8-category media classification, orphaned media detection, SQLite media-to-message relationship linking (`link_chat_media`), EXIF/timestamp metadata extraction, magic-byte file signature validation, corruption inspection, duplicate media clustering, and thumbnail generation (Pillow + pure-Python SVG fallback).
- **Backup Intelligence (`wtk/decryptor.py`, `wtk/backup_analyzer.py`):**
  - Format-specific `.crypt12` (fixed 67-byte header), `.crypt14` (protobuf header), and `.crypt15` (E2EE protobuf header + `HKDF-SHA256` key derivation) structural validators, user-authorized key parsers (64-char hex, 32-byte raw, 158-byte Android keyfile), and round-trip synthetic test fixtures for all three formats.
- **Advanced Chat Analyzer (`wtk/chat_analyzer.py`):**
  - Read-only SQLite browser (`mode=ro&immutable=1`), WAL (`-wal`) header and frame estimator, sender/date/keyword filtering, `.vcf`/`.csv`/`.json` contact matching, group conversation analytics, and chat record export to **JSON, CSV, HTML, and PDF** preserving message IDs and original UTC timestamps.
- **Advanced Android & ADB Module (`wtk/adb.py`):**
  - USB ADB & Android 11+ Wireless ADB (`adb pair` / `adb connect`) diagnostics, Android version/API detection, `df -h` storage availability parsing, WhatsApp (`com.whatsapp`) and WhatsApp Business (`com.whatsapp.w4b`) directory discovery, and post-pull `SHA-256`/`SHA-512` transfer verification.
- **AI-Assisted Forensic Analysis (`wtk/forensic_ai.py`):**
  - Local, offline-by-default heuristic analysis engine providing conversation summaries, missing date range explanations, backup difference narratives, suspicious file inconsistency flags, and structured findings explicitly separated into `verified_findings` and `inferred_observations`.
- **Professional Evidence Management (`wtk/evidence.py`, `wtk/reports.py`):**
  - Unique Evidence IDs (`EVID-...`), `SHA-256` + `SHA-512` checksums, append-only chain-of-custody records, signed vs checksum-verified evidence manifests (`cryptographically_signed_hmac_sha256` vs `checksum_verified_only`), PDF forensic certificates, and downloadable Evidence ZIP bundles.
- **12-Section Web Dashboard (`web/index.html`, `web/style.css`, `web/app.js`):**
  - Upgraded UI to 12 dedicated forensic workspaces with interactive SVG timeline charts, Dark/Light themes, keyboard shortcuts, and English/Hindi/Urdu localization.
- **Enterprise Security (`wtk/security.py`):**
  - Local session authentication with TTL expiration, CSRF token issuance/validation, `EncryptedTempStore` with `atexit` zero-wipe cleanup, secret-redacting `AuditLogger`, and dependency vulnerability scanner.

## [1.0.0] — 2025-02-20 (Branch: `main`)
- Initial release of WhatsApp Recovery Engine with read-only workspace scanning, `.crypt*` header detection, 8-category media discovery, SHA-256 export verification, readiness estimator, and 8-tab responsive web dashboard.
