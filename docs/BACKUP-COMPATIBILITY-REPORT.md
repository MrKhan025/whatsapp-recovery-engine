# Backup Compatibility Report — WhatsApp Recovery Engine v3.0

This report clearly separates **synthetic test fixtures verified in automated tests** from **genuine device backups that require user-owned keys and live validation**.

## Compatibility Matrix

| Format / Source | Inspection & Validation Status | Automated Test Coverage | Honest Limitations / Genuine Validation Required |
|---|---|---|---|
| **Unencrypted SQLite `msgstore.db` (modern `message`/`jid`/`chat`/`message_media`)** | **Implemented & Tested** (`PRAGMA integrity_check`, schema detection, WAL/SHM inspection, reconstruction) | Verified with synthetic fixtures (`sample-data/snapshot_v1`, `snapshot_v2`, `tests/test_v3_capabilities.py`) | Large production DBs (>500 MB) should be scanned on SSD/desktop; deleted rows overwritten by `VACUUM` cannot be recovered. |
| **Unencrypted SQLite `wa.db` (`wa_contacts`)** | **Implemented & Tested** | Verified with synthetic `wa.db` fixture | Contact matching requires user-accessible `wa.db` or `.vcf`/`.csv`/`.json` export. |
| **SQLite `-wal` & `-shm` Sidecars** | **Implemented & Tested** (WAL frame estimation + SHM WAL-index header check) | Verified with synthetic WAL & SHM fixtures | Uncheckpointed frames indicate potential pending changes; full carving of partial/corrupt WAL frames is not guaranteed. |
| **CRYPT12 (`.db.crypt12`)** | **Implemented & Tested (Synthetic)** — Fixed 67-byte header, IV at offset 51, AES-256-GCM + bounded zlib | Validated via synthetic round-trip, wrong-key, truncated, and zip-bomb fixtures | Genuine Android CRYPT12 validation requires a user-authorized 158-byte `key` file from the originating device. |
| **CRYPT14 (`.db.crypt14`)** | **Implemented & Tested (Synthetic)** — Protobuf variable header, AES-256-GCM + bounded zlib | Validated via synthetic round-trip, wrong-key, and truncated fixtures | WhatsApp has shipped minor protobuf header offset variations across Android builds; genuine device backups should be verified with the user's own authorized key. |
| **CRYPT15 (`.db.crypt15`, E2EE)** | **Implemented & Tested (Synthetic)** — Protobuf E2EE header, `HKDF-SHA256(root_key, info='backup encryption')`, AES-256-GCM + bounded zlib | Validated via synthetic round-trip, wrong-key, and truncated fixtures | Requires user's 64-hex E2EE backup key; never brute-forces passwords or extracts keys from WhatsApp's private sandbox. |
| **WhatsApp Chat Exports (`.txt`, `.json`, `.html`)** | **Implemented & Tested** | Verified with synthetic exports | Locale-specific date formats outside standard WhatsApp export patterns may require normalization. |
| **Android USB & Wireless ADB** | **Partially Validated (Mocked/Local)** | Unit-tested with mocked ADB outputs & local folder discovery | Live physical Android 11–15 device transfer requires an unlocked, user-authorized device with USB/Wireless Debugging enabled. |
| **Deleted Message Carving (Overwritten SQLite Pages)** | **Unavailable / Explicitly Non-Fabricated** | N/A | Only freelist page counts, WAL frame counts, ID gaps (`inferred_remnant`), and copies present in older user-owned backups (`verified_historical_copy`) are reported. |
