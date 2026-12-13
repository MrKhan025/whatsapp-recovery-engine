# Architecture — WhatsApp Recovery Engine v3.0

## Layered Modular Design

1. **Presentation & Entrypoints**
   - `main.py` / `wtk/__main__.py` / `wtk/cli.py`: Cross-platform CLI (`scan`, `compare`, `inspect-db`, `compare-db`, `reconstruct-chats`, `reconcile-ids`, `parse-export`, `verify-export`, `verify-certificate`, `encrypt-bundle`, `adb-check`, `device-compat`, `security-audit`, `init-sample`, `serve`).
   - `web/index.html`, `web/style.css`, `web/app.js`: Responsive 12-section dark/light dashboard (EN/HI/UR) with confirmation dialogs, paginated batch views, and zero external CDN dependencies.

2. **Security & Request Guard Layer**
   - `wtk/web_security.py`: Pure-ASGI `LocalGuardMiddleware` enforcing Host allow-lists (DNS rebinding protection), per-client sliding-window rate limiting (`429` + `Retry-After`), same-origin & `Sec-Fetch-Site` checks, JSON-only bodies, session/CSRF verification on every `/api/*` route, and strict security headers (CSP, `X-Frame-Options`, `nosniff`, `Referrer-Policy`).
   - `wtk/security.py`: Path traversal & symlink rejection, dual SHA-256/SHA-512 hashing, `open_sqlite_readonly` (`mode=ro&immutable=1`, `trusted_schema=OFF`), `EncryptedTempStore` (AES-256-GCM), `safe_extract_zip` (Zip-Slip & zip-bomb guards), `encrypt_export_bundle` / `decrypt_export_bundle` (PBKDF2-HMAC-SHA256 + AES-256-GCM), and secret-redacting `AuditLogger`.
   - `wtk/depcheck.py`: Offline CVE floor verification against installed Python packages.

3. **Forensic Analysis Engines**
   - `wtk/scanner.py` & `wtk/engine.py`: Read-only workspace traversal, multi-snapshot diffing.
   - `wtk/backup_analyzer.py` & `wtk/decryptor.py`: CRYPT12/14/15 header validators & authorized key handlers, SQLite WAL/SHM (`-wal`/`-shm`) inspection, backup chronology & incremental detection, message ID reconciliation, and compatibility matrix.
   - `wtk/chat_analyzer.py`: Read-only SQLite browser, TXT/JSON/HTML export parser, multi-backup conversation reconstruction with source provenance & confidence labels, deleted-record candidate analysis (`freelist_count`, WAL frames, ID gaps, older backups), missing-records reporting, and full-pagination PDF/HTML/CSV/JSON exports.
   - `wtk/media_engine.py`: 8-category media classification, magic-byte validation, corruption taxonomy, orphaned media detection, Pillow/SVG thumbnails, metadata inspection, and paginated batch processing.
   - `wtk/forensic_ai.py`: 100% local heuristic analyzer strictly separating `verified_findings` from `inferred_observations`.

4. **Evidence, Verification & Reporting Layer**
   - `wtk/evidence.py`: `EvidenceManager` (`EVID-...`, chain of custody, acquisition logs, timestamped investigator notes, searchable unified event history, signed/checksum manifests).
   - `wtk/verification.py` & `wtk/reports.py`: Exclusive `O_EXCL|O_NOFOLLOW` verified export, canonical `json-v2` verification certificates, PDF/HTML/JSON/CSV/ZIP report generators.
   - `wtk/adb.py`: Authorized USB/Wireless ADB diagnostics, Android Scoped Storage compatibility report, and interrupted-transfer resume planner.
