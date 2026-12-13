"""Backup Intelligence, Chronology & Compatibility Analyzer (`wtk/backup_analyzer.py`).

Implements:
- CRYPT12, CRYPT14, and CRYPT15 format identification and specification metadata
- Backup size, timestamp, embedded date, and integrity analysis
- Detection of suspiciously small or empty backup files
- Accessible SQLite database inspection + WAL/SHM (`-wal` / `-shm`) joint analysis
- Backup chronology ordering, inter-backup intervals, and incremental vs. full detection
- Multi-database message ID reconciliation and gap identification
- Honest Backup Compatibility Matrix (never claims a backup is healthy without validation)
"""

from __future__ import annotations

import re
import struct
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .chat_analyzer import inspect_chat_database, is_sqlite_file
from .decryptor import FORMAT_SPECS, identify_crypt_format, inspect_crypt_header

CRYPT_PATTERN = re.compile(r"\.crypt(?P<ver>\d{1,2})$", re.IGNORECASE)
DATE_IN_NAME_PATTERN = re.compile(r"(?P<date>20\d{2}-\d{2}-\d{2})")

MIN_HEALTHY_CRYPT_BYTES = 256
MIN_HEALTHY_SQLITE_BYTES = 1024


def inspect_sqlite_shm(db_path: Path | str) -> dict[str, Any]:
    """Inspect a SQLite WAL-index (-shm) sidecar header if present alongside a database."""
    p = Path(db_path)
    shm_path = Path(f"{p}-shm")
    if not shm_path.exists() or not shm_path.is_file() or shm_path.is_symlink():
        return {
            "shm_present": False,
            "shm_size": 0,
            "valid_wal_index_header": False,
            "wal_index_version": None,
            "page_size": 0,
            "max_frame": 0,
            "n_pages": 0,
        }

    size = shm_path.stat().st_size
    info: dict[str, Any] = {
        "shm_present": True,
        "shm_size": size,
        "valid_wal_index_header": False,
        "wal_index_version": None,
        "page_size": 0,
        "max_frame": 0,
        "n_pages": 0,
    }
    if size >= 48:
        with shm_path.open("rb") as fh:
            hdr = fh.read(48)
        # SQLite WAL-index header: iVersion (u32 LE = 3007000), unused, iChange, isInit, bigEndCksum, szPage (u16), mxFrame (u32), nPage (u32)
        i_version = struct.unpack_from("<I", hdr, 0)[0]
        is_init = hdr[12]
        sz_page = struct.unpack_from("<H", hdr, 14)[0]
        mx_frame = struct.unpack_from("<I", hdr, 16)[0]
        n_pages = struct.unpack_from("<I", hdr, 20)[0]
        info["wal_index_version"] = i_version
        info["valid_wal_index_header"] = (i_version == 3007000 and is_init in (0, 1))
        info["page_size"] = 65536 if sz_page == 1 else sz_page
        info["max_frame"] = mx_frame
        info["n_pages"] = n_pages
    return info


def inspect_backup_file(path: Path | str, sha256_digest: str | None = None) -> dict[str, Any]:
    """Analyze a single backup or database candidate with format-specific CRYPT12/14/15 & WAL/SHM metadata."""
    p = Path(path)
    stat = p.stat()
    size = stat.st_size
    mtime = int(stat.st_mtime)
    name_lower = p.name.lower()

    crypt_match = CRYPT_PATTERN.search(name_lower)
    date_match = DATE_IN_NAME_PATTERN.search(p.name)
    backup_date_hint = date_match.group("date") if date_match else None

    is_encrypted = bool(crypt_match or ".crypt" in name_lower)
    crypt_version = identify_crypt_format(p) if is_encrypted else None
    crypt_spec = FORMAT_SPECS.get(crypt_version or "", None) if is_encrypted else None
    crypt_hdr = inspect_crypt_header(p) if is_encrypted else None

    suspicious = False
    warnings: list[str] = []
    status = "healthy"
    validation_level = "unvalidated"

    if size == 0:
        suspicious = True
        status = "empty"
        validation_level = "failed_empty"
        warnings.append("Backup file is empty (0 bytes).")
    elif is_encrypted and size < MIN_HEALTHY_CRYPT_BYTES:
        suspicious = True
        status = "suspiciously_small"
        validation_level = "failed_truncated"
        warnings.append(
            f"Encrypted backup ({size} bytes) is smaller than minimum expected header/payload size ({MIN_HEALTHY_CRYPT_BYTES} bytes)."
        )
    elif is_encrypted:
        if crypt_hdr and crypt_hdr.get("header_complete"):
            validation_level = "header_validated_payload_encrypted"
        else:
            suspicious = True
            status = "invalid_header"
            validation_level = "failed_header"
            warnings.append("Encrypted backup header failed structural validation.")

    sqlite_info: dict[str, Any] | None = None
    shm_info: dict[str, Any] | None = None
    if not is_encrypted and (p.suffix.lower() in (".db", ".sqlite", ".sqlite3") or is_sqlite_file(p)):
        sqlite_info = inspect_chat_database(p, sample_limit=25)
        shm_info = inspect_sqlite_shm(p)
        if not sqlite_info.get("ok"):
            suspicious = True
            status = "corrupt_or_unreadable"
            validation_level = "failed_sqlite_integrity"
            warnings.append(f"SQLite integrity check failed: {sqlite_info.get('integrity')}")
        elif size < MIN_HEALTHY_SQLITE_BYTES:
            suspicious = True
            status = "suspiciously_small"
            validation_level = "sqlite_small"
            warnings.append(f"SQLite database is unusually small ({size} bytes).")
        else:
            validation_level = "validated_sqlite_integrity_ok"

    return {
        "name": p.name,
        "path": str(p),
        "size": size,
        "modified": mtime,
        "modified_iso": datetime.fromtimestamp(mtime, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "backup_date_in_filename": backup_date_hint,
        "sha256": sha256_digest or (sqlite_info.get("sha256") if sqlite_info else ""),
        "encrypted": is_encrypted,
        "encryption_format": crypt_version,
        "format_specification": crypt_spec,
        "crypt_header": crypt_hdr,
        "decryption_attempted": False,
        "is_sqlite": bool(sqlite_info and sqlite_info.get("is_sqlite")),
        "sqlite": sqlite_info,
        "shm_diagnostics": shm_info,
        "validation_level": validation_level,
        "suspicious": suspicious,
        "status": status,
        "warnings": warnings,
    }


def analyze_backup_chronology(entries: list[dict[str, Any]]) -> dict[str, Any]:
    """Order backup files chronologically, detect duplicate backups, and classify incremental vs. full changes."""
    backup_entries = [
        e for e in entries
        if e.get("kind") == "backup_candidate" or e.get("sqlite") is not None
    ]

    def _sort_key(item: dict[str, Any]) -> tuple[str, int, str]:
        date_hint = item.get("backup_date_in_filename") or ""
        mtime = int(item.get("modified", 0))
        if date_hint:
            return (date_hint, mtime, item.get("name", ""))
        iso_day = datetime.fromtimestamp(mtime, tz=timezone.utc).strftime("%Y-%m-%d") if mtime else "0000-00-00"
        return (iso_day, mtime, item.get("name", ""))

    ordered = sorted(backup_entries, key=_sort_key)
    seen_hashes: dict[str, str] = {}
    duplicate_backups: list[dict[str, Any]] = []
    timeline: list[dict[str, Any]] = []
    prev_size: int | None = None
    prev_day: datetime | None = None

    for idx, item in enumerate(ordered):
        sha = str(item.get("sha256") or "")
        size = int(item.get("size", 0))
        date_hint = item.get("backup_date_in_filename")
        effective_date = date_hint or datetime.fromtimestamp(
            int(item.get("modified", 0)), tz=timezone.utc
        ).strftime("%Y-%m-%d")

        cur_dt: datetime | None = None
        try:
            cur_dt = datetime.strptime(effective_date, "%Y-%m-%d").replace(tzinfo=timezone.utc)
        except ValueError:
            cur_dt = None

        gap_days: int | None = None
        if cur_dt and prev_day:
            gap_days = (cur_dt - prev_day).days

        is_dup = bool(sha and sha in seen_hashes)
        if is_dup:
            duplicate_backups.append({
                "name": item.get("name"),
                "duplicate_of": seen_hashes[sha],
                "sha256": sha,
                "size": size,
            })
        elif sha:
            seen_hashes[sha] = str(item.get("name", ""))

        # Classify backup delta relative to predecessor
        if idx == 0:
            backup_role = "baseline_earliest"
        elif is_dup:
            backup_role = "exact_duplicate"
        elif size == 0:
            backup_role = "empty_corrupt"
        elif prev_size is not None and size >= prev_size and (size - prev_size) <= max(4096, int(prev_size * 0.25)):
            backup_role = "incremental_growth"
        elif prev_size is not None and size < prev_size:
            backup_role = "shrunk_or_pruned"
        else:
            backup_role = "full_or_major_delta"

        timeline.append({
            "order": idx + 1,
            "name": item.get("name"),
            "relative_path": item.get("relative_path", item.get("name")),
            "effective_date": effective_date,
            "date_source": "filename" if date_hint else "filesystem_mtime",
            "size": size,
            "size_delta_bytes": (size - prev_size) if prev_size is not None else 0,
            "gap_days_from_previous": gap_days,
            "format": item.get("encryption_format") or (
                item.get("sqlite", {}).get("format_type") if isinstance(item.get("sqlite"), dict) else "unknown"
            ),
            "backup_role": backup_role,
            "status": item.get("status", "unknown"),
            "sha256": sha,
        })
        if size > 0:
            prev_size = size
        if cur_dt:
            prev_day = cur_dt

    return {
        "total_ordered_backups": len(timeline),
        "duplicate_backup_count": len(duplicate_backups),
        "duplicate_backups": duplicate_backups,
        "chronology": timeline,
    }


def reconcile_message_ids(db_paths: list[Path | str]) -> dict[str, Any]:
    """Reconcile numeric message IDs across one or more accessible SQLite databases to detect gaps & lineage."""
    per_db: list[dict[str, Any]] = []
    all_ids: dict[int, list[str]] = {}

    for raw in db_paths:
        p = Path(raw)
        info = inspect_chat_database(p, sample_limit=5000)
        if not info.get("ok"):
            per_db.append({
                "database": str(p),
                "name": p.name,
                "ok": False,
                "error": info.get("integrity", "unreadable"),
            })
            continue

        numeric_ids: list[int] = []
        for msg in info.get("sample_messages", []):
            try:
                mid = int(msg["id"])
                numeric_ids.append(mid)
                all_ids.setdefault(mid, []).append(p.name)
            except (KeyError, ValueError, TypeError):
                continue

        numeric_ids = sorted(set(numeric_ids))
        missing_ranges: list[dict[str, int]] = []
        for a, b in zip(numeric_ids, numeric_ids[1:]):
            if b - a > 1:
                missing_ranges.append({"from_id": a + 1, "to_id": b - 1, "missing_count": b - a - 1})

        per_db.append({
            "database": str(p),
            "name": p.name,
            "ok": True,
            "schema_type": info.get("format_type"),
            "message_count": len(numeric_ids),
            "min_id": numeric_ids[0] if numeric_ids else None,
            "max_id": numeric_ids[-1] if numeric_ids else None,
            "missing_id_ranges": missing_ranges,
            "missing_id_total": sum(r["missing_count"] for r in missing_ranges),
        })

    present_only_in_subset = [
        {"message_id": mid, "present_in": sorted(set(dbs))}
        for mid, dbs in sorted(all_ids.items())
        if len(set(dbs)) < len([d for d in per_db if d.get("ok")])
    ]

    return {
        "databases_analyzed": len(db_paths),
        "per_database": per_db,
        "unique_message_ids_total": len(all_ids),
        "partially_present_ids": present_only_in_subset,
        "disclaimer": (
            "Missing numeric message IDs indicate sequence gaps in the accessible SQLite table. "
            "They may reflect deleted messages, system events, or schema-specific ID allocation and "
            "never guarantee that deleted row content is still recoverable."
        ),
    }


def generate_backup_compatibility_report(entries: list[dict[str, Any]]) -> dict[str, Any]:
    """Generate an honest compatibility matrix distinguishing verified, header-only, and incompatible backups."""
    backup_entries = [
        e for e in entries
        if e.get("kind") == "backup_candidate" or e.get("sqlite") is not None
    ]
    rows: list[dict[str, Any]] = []
    counts = {"validated": 0, "header_only_needs_key": 0, "corrupt_or_empty": 0, "unsupported": 0}

    for item in backup_entries:
        size = int(item.get("size", 0))
        is_enc = bool(item.get("encrypted"))
        sqlite_info = item.get("sqlite") if isinstance(item.get("sqlite"), dict) else None
        fmt = item.get("encryption_format") or (sqlite_info.get("format_type") if sqlite_info else "unknown")

        if size == 0 or item.get("status") in ("empty", "corrupt_or_unreadable", "invalid_header", "suspiciously_small"):
            compat = "corrupt_or_empty"
            counts["corrupt_or_empty"] += 1
            note = "; ".join(item.get("warnings", [])) or "File failed structural or size validation."
        elif is_enc:
            if fmt in FORMAT_SPECS:
                compat = "header_only_needs_key"
                counts["header_only_needs_key"] += 1
                note = f"{fmt.upper()} header inspected; full payload validation requires user-authorized key."
            else:
                compat = "unsupported"
                counts["unsupported"] += 1
                note = f"Format '{fmt}' is not in the validated CRYPT12/14/15 handler set."
        elif sqlite_info and sqlite_info.get("ok"):
            compat = "validated"
            counts["validated"] += 1
            note = f"SQLite PRAGMA integrity_check='ok' ({fmt}, {sqlite_info.get('message_count', 0)} messages)."
        else:
            compat = "unsupported"
            counts["unsupported"] += 1
            note = "File is neither a validated SQLite database nor a supported CRYPT12/14/15 backup."

        rows.append({
            "name": item.get("name"),
            "format": fmt,
            "size": size,
            "compatibility_status": compat,
            "validated_payload": compat == "validated",
            "note": note,
        })

    return {
        "summary": counts,
        "items": rows,
        "supported_formats": ["sqlite (msgstore.db, wa.db)", "crypt12", "crypt14", "crypt15"],
        "honesty_notice": (
            "Encrypted backups (.crypt12/.crypt14/.crypt15) are marked 'header_only_needs_key' until decrypted "
            "with a user-authorized key and verified via SQLite PRAGMA integrity_check."
        ),
    }


def generate_backup_health_report(entries: list[dict[str, Any]], source_root: str = "") -> dict[str, Any]:
    """Generate a structured Backup Health Report with chronology and compatibility analysis."""
    backup_entries = [
        e for e in entries
        if e.get("kind") == "backup_candidate" or e.get("sqlite") is not None
    ]

    encrypted_backups = [e for e in backup_entries if e.get("encrypted")]
    sqlite_backups = [e for e in backup_entries if e.get("sqlite") and e["sqlite"].get("supported")]
    healthy_sqlite = [e for e in sqlite_backups if e["sqlite"].get("ok")]
    corrupt_sqlite = [e for e in sqlite_backups if not e["sqlite"].get("ok")]
    suspicious_files = [e for e in backup_entries if e.get("suspicious") or e.get("size", 0) == 0]

    format_counts: dict[str, int] = {"crypt12": 0, "crypt14": 0, "crypt15": 0, "sqlite": len(sqlite_backups)}
    for e in encrypted_backups:
        fmt = str(e.get("encryption_format") or "crypt_other")
        format_counts[fmt] = format_counts.get(fmt, 0) + 1

    warnings: list[str] = []
    if not backup_entries:
        health_status = "No Backups Found"
        warnings.append("No WhatsApp database or .crypt* backup files were found in the scanned directory.")
    elif corrupt_sqlite or (suspicious_files and len(suspicious_files) == len(backup_entries)):
        health_status = "Critical"
    elif suspicious_files:
        health_status = "Warning"
    elif encrypted_backups or len(healthy_sqlite) != len(backup_entries):
        health_status = "Not Fully Validated"
        warnings.append(
            f"{len(backup_entries) - len(healthy_sqlite)} of {len(backup_entries)} backup file(s) could not be "
            "validated (encrypted or not an accessible SQLite database). Decrypt with your own key, then run 'analyze-backups'."
        )
    else:
        health_status = "Healthy"

    for item in suspicious_files:
        for w in item.get("warnings", []):
            warnings.append(f"{item['name']}: {w}")
        if not item.get("warnings") and item.get("size", 0) == 0:
            warnings.append(f"{item['name']}: Empty backup file (0 bytes).")

    for item in corrupt_sqlite:
        warnings.append(f"{item['name']}: SQLite integrity check returned '{item['sqlite'].get('integrity')}'.")

    timestamps = [int(e.get("modified", 0)) for e in backup_entries if e.get("modified")]
    newest_ts = max(timestamps) if timestamps else None
    oldest_ts = min(timestamps) if timestamps else None

    return {
        "source": source_root,
        "generated_at": datetime.now(tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "health_status": health_status,
        "total_backup_files": len(backup_entries),
        "encrypted_crypt_count": len(encrypted_backups),
        "format_breakdown": format_counts,
        "accessible_sqlite_count": len(sqlite_backups),
        "healthy_sqlite_count": len(healthy_sqlite),
        "validation_coverage": {"validated": len(healthy_sqlite), "unvalidated": len(backup_entries) - len(healthy_sqlite)},
        "corrupt_sqlite_count": len(corrupt_sqlite),
        "suspicious_or_empty_count": len(suspicious_files),
        "oldest_backup_timestamp": (
            datetime.fromtimestamp(oldest_ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
            if oldest_ts else None
        ),
        "newest_backup_timestamp": (
            datetime.fromtimestamp(newest_ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
            if newest_ts else None
        ),
        "backups": backup_entries,
        "chronology": analyze_backup_chronology(backup_entries),
        "compatibility_report": generate_backup_compatibility_report(backup_entries),
        "warnings": warnings,
        "limitations": [
            "CRYPT12 (fixed 67B header), CRYPT14 (protobuf header), and CRYPT15 (HKDF-SHA256 E2EE key) have distinct binary layouts and key derivations.",
            "Encrypted backups are never brute-forced or decrypted without a user-authorized key.",
            "SQLite integrity checks verify page/B-tree consistency but cannot reconstruct overwritten pages without an older snapshot.",
            "A backup is never reported as payload-validated unless decrypted and verified with SQLite PRAGMA integrity_check.",
        ],
    }
