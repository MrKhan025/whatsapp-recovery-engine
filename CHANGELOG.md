# Changelog

All notable changes to **WhatsApp Recovery Engine** are documented in this file.

## [3.0.0] — 2026-12-13 (Major Forensic & Architecture Release)

### Added — Backup Intelligence (Phase 3)
- **Deep SQLite/WAL/Freelist Engine (`wtk/backup_intel.py`, `POST /api/backups/analyze`, `python main.py analyze-backups`):** 100-byte SQLite header truncation check, `quick_check` + `integrity_check` + `foreign_key_check`, schema-family SHA-256 fingerprint, frame-by-frame WAL salt/checksum validation + non-destructive working-copy WAL merge, opt-in freelist string carving (`fragment`), and restore-resilient `key_id` message reconciliation without silent row caps.
- **Honest Backup Health Status (`wtk/backup_analyzer.py`):** Returns `"Not Fully Validated"` + `validation_coverage` instead of `"Healthy"` when unvalidated encrypted backups are present.
- **SQLite `-shm` WAL-index header inspection** (`inspect_sqlite_shm`) alongside existing `-wal` diagnostics.
- **Backup chronology & incremental detection** (`analyze_backup_chronology`, `GET /api/backup/chronology`): chronological ordering, inter-backup gap intervals, exact duplicate detection, and incremental vs. full/shrunk backup classification.
- **Multi-database message ID reconciliation** (`reconcile_message_ids`, `POST /api/backup/reconcile-ids`, `python main.py reconcile-ids`).
- **Honest Backup Compatibility Matrix** (`generate_backup_compatibility_report`): explicitly separates `validated` SQLite DBs from `header_only_needs_key` encrypted backups and `corrupt_or_empty` files.

### Added — Chat Reconstruction & Deleted-Record Candidates (Phase 4)
- **Multi-backup conversation reconstruction** (`reconstruct_conversation_history`, `POST /api/chat/reconstruct`, `python main.py reconstruct-chats`): merges accessible user-owned SQLite copies chronologically with deterministic duplicate resolution, `source_reference`, `recovery_classification`, and `confidence_label` (`verified_primary` vs `verified_historical_copy`).
- **Deleted-record candidate analysis** (`analyze_deleted_candidates`, `POST /api/chat/deleted-candidates`): reports SQLite `freelist_count`, WAL uncheckpointed frames, numeric ID sequence gaps (`inferred_remnant`), and messages recoverable from older accessible backups (`verified_historical_copy`) without fabricating deleted content.
- **Missing records & attachments report** (`generate_missing_records_report`, `POST /api/chat/missing-report`).

### Added — Media Engine, Forensic Center & ADB/Termux (Phases 5–7)
- **Media corruption taxonomy, extended Pillow/EXIF metadata & paginated batching** (`classify_corruption_detail`, `inspect_media_metadata`, `batch_process_media`, `POST /api/media/batch`, `POST /api/media/metadata`).
- **Tamper-evident hash-chained JSONL custody log (`wtk/custody.py`, `custody-add`, `custody-verify`):** Append-only `0600` log with `prev_hash`, optional HMAC-SHA256, secret redaction, and external `expected_head` truncation detection.
- **Investigator notes, acquisition logs & searchable forensic event history** (`add_investigator_note`, `record_acquisition_log`, `search_events`, `POST /api/evidence/notes`, `POST /api/evidence/acquisition`, `GET /api/evidence/events`).
- **Self-contained HTML Forensic Report** (`write_html_forensic_report`, `GET /api/report/html`) with explicit non-certification notice.
- **Android/Termux/ADB compatibility diagnostics & interrupted-transfer resume planner** (`generate_device_compatibility_report`, `plan_resumable_transfer`, `GET /api/adb/compatibility`, `POST /api/adb/resume-plan`, `python main.py device-compat`).

### Added — Security, UI/UX, Packaging & Tests (Phases 8–12)
- **Per-client sliding-window API rate limiter** (`SlidingWindowRateLimiter` in `wtk/web_security.py`, `429 Too Many Requests` + `Retry-After`, configurable via `WRE_RATE_LIMIT_PER_MIN`).
- **Safe ZIP archive extraction** (`safe_extract_zip`: Zip-Slip, symlink, file-count, and zip-bomb ratio protections).
- **Optional AES-256-GCM encrypted export bundles** (`encrypt_export_bundle` / `decrypt_export_bundle`, `POST /api/export/encrypt`, `python main.py encrypt-bundle`).
- **Dashboard v3.0 controls** wired to all new endpoints, plus accessible confirmation modal and paginated media controls.
- **Cross-platform packaging**: `start.bat`, `scripts/install-linux-macos.sh`, `scripts/install-windows.ps1`, `.env.example`, updated `scripts/termux-install.sh` (`--check-only`), and CI `mypy` check.
- **New documentation**: `docs/PRIVACY.md`, `docs/ARCHITECTURE.md`, `docs/BACKUP-COMPATIBILITY-REPORT.md`, and `docs/TEST-REPORT.md`.
- **New v3.0 regression test suite** (`tests/test_v3_capabilities.py`).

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
