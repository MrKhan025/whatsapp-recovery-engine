# Security & Forensic Ethics Policy (v2.1)

## Reporting a vulnerability

Please open a **private** security advisory on GitHub (Security → Report a vulnerability) rather than a public issue. Include the version, steps to reproduce, and impact. Dependency advisories are tracked by Dependabot and a weekly `pip-audit` CI run.

## 1. Security architecture & threat model

The engine is for defensive, user-authorised digital forensics and backup recovery. Everything it reads (file names, chat text, SQLite databases, images) is treated as **untrusted input**. Controls, with where they live:

- **Loopback-only by default** — `validate_bind_host` (`wtk/security.py`). Binding anywhere else requires `serve --allow-remote`, which forces token authentication and prints a bootstrap token.
- **Request guard** (`wtk/web_security.py`) on every request: `Host` allow-list (DNS-rebinding defence), same-origin / `Sec-Fetch-Site` check for state-changing methods, `application/json` only, strict CSP, `X-Frame-Options: DENY`, `nosniff`.
- **Sessions & CSRF** (`LocalSessionManager`) — bounded TTL, capped count, digest-only storage, CSRF fails closed. When enforcement is on it covers **all** `/api/*` routes except status/i18n/session bootstrap; the policy cannot be relaxed anonymously and never in remote mode.
- **Read-only source guarantee** — SQLite opened `mode=ro&immutable=1`, `query_only=ON`, `trusted_schema=OFF`.
- **Path & symlink defence** — `validate_safe_path`, `validate_export_destination`; exports use exclusive no-follow creation.
- **Input hygiene** — CSV formula neutralisation, escaped SVG, Pillow limited to JPEG/PNG/GIF/WEBP/BMP, bounded decompression and file sizes.
- **Data at rest** — reports, decrypted databases, exports and thumbnails are `0600` (directories `0700`); `EncryptedTempStore` uses AES-256-GCM.
- **Secret-free audit log** — fields matching `key|secret|token|password|message|text|body` are redacted.
- **Zero telemetry, offline-first** — no analytics or network calls.

## 2. Cryptographic verification

- Every evidence item, export and report is hashed with **SHA-256 and SHA-512**.
- Certificates declare `verification_mode`: `cryptographically_signed_hmac_sha256` (key >= 16 bytes, HMAC over canonical `json-v2` manifest) or `checksum_verified_only`.
- Re-verify any certificate independently: `python main.py verify-certificate verification-certificate.json --key <KEY>`.

## 3. Dependency policy

Floors in `requirements.txt` are the first patched releases; **do not add upper caps below the current major**. `python main.py security-audit --strict` (offline) and CI `pip-audit` (online) must pass.

## 4. Prohibited operations

This project **never** brute-forces passwords/keys/PINs, bypasses OTP or two-step verification, exploits Android kernel vulnerabilities or scoped-storage restrictions, or claims guaranteed recovery of overwritten data.
