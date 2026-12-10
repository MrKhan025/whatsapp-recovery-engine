# Security audit — v2.0.0 → v2.1.0 (2026-12-09)

Scope: full source review of `wtk/`, `web/`, Docker/CI/packaging. Advisory data was checked against public
trackers (Debian, NVD, OSV, GitLab, vendor release notes) on the audit date.

## A. Dependency findings ("the update issue")

The root cause is one pattern: **upper version caps that exclude every patched release.**

| Package (v2.0 range) | Why it matters | Fixed in | v2.1 range |
|---|---|---|---|
| `reportlab>=4.0,<5.0` | 5.1.3 (2026-12-01) fixes **three** issues: pickle deserialisation via `reportlab.lib.fontfinder`, `rl_safe_eval` unbounded memory via `<<`/`>>`, weak default PDF encryption strength | 5.1.3 | `>=5.1.3,<6` |
| `Pillow>=10.0,<12.0` | Pillow 13.0.0 fixes 41 advisories (5 critical / 23 high): JPEG decoder overflow, EPS→Ghostscript argument injection (CVE-2026-112900), decompression-bomb bypass via `seek()` … The app opens **untrusted** images. | 13.0.0 (needs Python ≥ 3.11) | `>=13.0.0,<14` |
| `cryptography>=42,<45` | OpenSSL bundled in wheels (GHSA-537c-gmf6-5ccf, < 48.0.1), CVE-2026-69249 (< 49), CVE-2026-69247 (< 50) and others | 50.0.0 | `>=50.0.0,<60` |
| `fastapi>=0.110` (→ Starlette) | CVE-2026-48710, CVE-2026-54282 (`request.url` Host/path), CVE-2026-48818 (`StaticFiles`, Windows), CVE-2026-54283, CVE-2026-48817 | Starlette 1.3.x | `fastapi>=0.137.2`, `starlette>=1.3.1` |
| (transitive) `h11` | CVE-2025-43859 chunked-body parsing | 0.16.0 | `>=0.16.0` |

Also: `cryptography`, `Pillow`, `pydantic` were missing from `requirements.txt`, so decryption/thumbnails failed on a plain install.

## B. Code findings

| # | Sev. | CWE | Finding (v2.0) | Fix | Test |
|---|---|---|---|---|---|
| 1 | High | 306/287 | `/api/auth/policy` (disable auth) and `/api/auth/session` (mint tokens, unbounded TTL) were unauthenticated; auth checked on 3 of ~25 routes | Single guard middleware on all `/api/*`; policy tightening-only without a session; bootstrap secret; TTL clamp; session cap | `TestSessionManagerHardening`, `TestGuardMiddleware` |
| 2 | High | 352 | CSRF check `if require_csrf and csrf_token is not None` — skipped when the header was absent | Fail-closed; plus Origin/Sec-Fetch-Site/Content-Type checks | `test_csrf_fails_closed_when_missing`, `test_blocks_cross_site_post_and_form_content_type` |
| 3 | High | 346/1385 | No `Host` validation → DNS rebinding to a local API that scans/decrypts/exports arbitrary paths; no CSP/frame headers | Host allow-list, CSP, XFO, nosniff | `test_host_allowlist_blocks_dns_rebinding_and_smuggling` |
| 4 | High | 668 | `SECURITY.md` promised `validate_local_bind_host` / `--allow-remote`; neither existed, Dockerfile bound `0.0.0.0` | `validate_bind_host`, `--allow-remote` ⇒ enforced + locked auth | `test_bind_policy` |
| 5 | Med | 1236 | CSV formula injection in chat export and file inventory (names/senders/text are attacker-controlled) | `sanitize_csv_cell` | `TestCsvInjection` |
| 6 | Med | 79/91 | Unescaped file name in fallback SVG thumbnail; Pillow could be fed EPS/other plugins via content sniffing; name collisions | `xml.escape`, `formats=` allow-list, pixel cap, hashed names | `TestThumbnailInjection` |
| 7 | Med | 409 | `zlib.decompress` unbounded on decrypted payload (260 KB → 256 MiB shown) and no input cap | `bounded_zlib_decompress`, size caps | `test_decompression_bomb_*` |
| 8 | Med | 22/200 | API `key` string was opened as a **file path** if it existed (existence/size oracle, arbitrary local file as key) | `allow_path=False` for API | `test_api_mode_never_treats_key_as_a_path` |
| 9 | Med | 732 | Reports, decrypted DBs, exports world-readable (`0644`) | `write_private_file` 0600, dirs 0700 | `test_*_owner_only`, `test_exported_file_*` |
| 10 | Med | 59/367 | Export destination symlink test ran *after* `resolve()` (no-op); check-then-copy race; no protected-path check | `validate_export_destination`; `O_EXCL\|O_NOFOLLOW` copy | `TestExportHardening` |
| 11 | Low | 347 | Manifest joined with `\|`/newline → forgeable by file name; certificate could not be verified by the tool | canonical `json-v2` (legacy still verifies), `verify_certificate` | `test_pipe_in_filename_*`, `test_roundtrip_certificate_*` |
| 12 | Low | 327 | `EncryptedTempStore` = home-made HMAC/XOR stream cipher | AES-256-GCM | `test_aes_gcm_roundtrip_*` |
| 13 | Low | 88 | ADB serial from `adb devices` passed to `adb -s` unvalidated | regex allow-list | — |
| 14 | Low | 1021 | CI wrote `GITHUB_TOKEN` into `.git/config`; `pip-audit … \|\| true` and a fake ignore id ⇒ vulnerable deps never failed CI; `B608` globally skipped | official checkout (`persist-credentials: false`), blocking audits, weekly schedule | CI |
| 15 | Info | — | Chat PDF export silently truncated to 200 records / 110 chars (evidence completeness) | full pagination | `test_pdf_export_writes_every_record` |
| 16 | Info | — | Docker image lacked `sample-data`, wrote to read-only FS, no healthcheck | env-configurable dirs, fallback, healthcheck | — |

`# nosec` dynamic-SQL lines were reviewed: identifiers are regex-validated and double-quoted (`_quote_ident`) — not injectable.

## C. Not changed / follow-ups

- Pin GitHub Actions to commit SHAs (Dependabot is configured to keep them current).
- Generate a hash-locked lock file (`pip-compile --generate-hashes`) for reproducible installs.
- `EncryptedTempStore.secure_remove` is best-effort on SSD/journaled filesystems.
- Python cannot reliably zero key material in memory; decrypted keys live until garbage collection.
- Termux uses `--extra-index-url` (dependency-confusion class risk); floors limit but do not remove it.
