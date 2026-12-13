"""Backup intelligence (`wtk/backup_intel.py`) — v3.0, phases 3 and 4.

Everything here works on *user-owned copies* and never modifies the originals. Each result carries
an explicit evidence label so a reader can tell apart:

* ``validated``        – a check was actually executed and passed
* ``unvalidated``      – the data could not be checked (e.g. encrypted, no key)
* ``exact_copy``       – bytes/text read verbatim from an accessible backup (source referenced)
* ``inferred``         – a gap or pattern that suggests something existed; **no content available**
* ``fragment``         – unstructured remnants (freelist); not attributable to a message

Nothing is ever fabricated, and "permanently deleted data" is never reported as recoverable unless an
exact copy exists in another accessible snapshot.
"""

from __future__ import annotations

import hashlib
import re
import shutil
import sqlite3
import struct
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from .backup_analyzer import inspect_backup_file
from .chat_analyzer import _SAFE_IDENT_RE, _quote_ident, _to_epoch_seconds
from .security import open_sqlite_readonly, sha256_file, validate_safe_path

SQLITE_MAGIC = b"SQLite format 3\x00"
WAL_MAGICS = {0x377F0682: "<", 0x377F0683: ">"}
WAL_HEADER = 32
WAL_FRAME_HEADER = 24
MAX_RECONCILE_RECORDS = 3_000_000
_DATE_IN_NAME = re.compile(r"(?P<d>\d{4}-\d{2}-\d{2})")
_PRINTABLE_RUN = re.compile(rb"[\x20-\x7e\xc2-\xf4\x80-\xbf]{6,}")

LIMITATIONS = [
    "Only accessible SQLite copies are analysed; encrypted backups stay 'unvalidated' until decrypted with a user-authorised key.",
    "'integrity_check = ok' proves B-tree/page consistency, not that every message ever sent is present.",
    "Row-id gaps and missing keys show that records existed; their content is available only when an exact copy exists in another snapshot.",
    "Freelist fragments are unstructured and cannot be attributed to a conversation, sender or time.",
    "Disappearing messages, user deletions, 'delete for everyone' and partial backups all look identical in a diff.",
]


# --------------------------------------------------------------------------------------------------
# SQLite header / truncation
# --------------------------------------------------------------------------------------------------
def read_sqlite_header(path: Path | str) -> dict[str, Any]:
    p = Path(path)
    size = p.stat().st_size
    with p.open("rb") as fh:
        raw = fh.read(100)
    if len(raw) < 100 or not raw.startswith(SQLITE_MAGIC):
        return {"is_sqlite": False, "file_size": size}
    page_size = struct.unpack(">H", raw[16:18])[0]
    page_size = 65536 if page_size == 1 else page_size
    change_counter, db_pages, free_trunk, free_count, schema_cookie, schema_format = struct.unpack(">IIIIII", raw[24:48])
    encoding, user_version = struct.unpack(">II", raw[56:64])
    app_id = struct.unpack(">I", raw[68:72])[0]
    valid_for = struct.unpack(">I", raw[92:96])[0]
    valid_page_sz = 512 <= page_size <= 65536 and (page_size & (page_size - 1)) == 0
    # The in-header page count is only trustworthy when change counter == version-valid-for.
    header_count_trusted = db_pages > 0 and change_counter == valid_for
    actual_pages = size // page_size if valid_page_sz else 0
    expected = db_pages * page_size if header_count_trusted and valid_page_sz else None
    return {
        "is_sqlite": True,
        "file_size": size,
        "page_size": page_size,
        "page_size_valid": valid_page_sz,
        "header_page_count": db_pages,
        "header_page_count_trusted": header_count_trusted,
        "actual_page_count": actual_pages,
        "expected_size": expected,
        "truncated": bool(expected is not None and size < expected),
        "partial_page_at_end": bool(valid_page_sz and size % page_size),
        "journal_mode_wal": raw[18] == 2 and raw[19] == 2,
        "freelist_trunk_page": free_trunk,
        "freelist_page_count": free_count,
        "schema_cookie": schema_cookie,
        "schema_format": schema_format,
        "text_encoding": {1: "UTF-8", 2: "UTF-16le", 3: "UTF-16be"}.get(encoding, f"unknown({encoding})"),
        "user_version": user_version,
        "application_id": app_id,
        "file_change_counter": change_counter,
    }


# --------------------------------------------------------------------------------------------------
# WAL: validated frame parsing + merge on a working copy
# --------------------------------------------------------------------------------------------------
def _wal_checksum(data: bytes, s0: int, s1: int, endian: str) -> tuple[int, int]:
    mask = 0xFFFFFFFF
    for x0, x1 in struct.iter_unpack(endian + "II", data):
        s0 = (s0 + x0 + s1) & mask
        s1 = (s1 + x1 + s0) & mask
    return s0, s1


def analyze_wal(db_path: Path | str) -> dict[str, Any]:
    """Parse ``<db>-wal`` and count frames whose salts **and** checksums validate.

    v2.0 estimated frames from file size alone, which also counted stale frames from older WAL generations.
    """
    p = Path(db_path)
    wal = p.with_name(p.name + "-wal")
    shm = p.with_name(p.name + "-shm")
    out: dict[str, Any] = {
        "wal_present": False,
        "shm_present": shm.is_file() and not shm.is_symlink(),
        "valid_header": False,
        "valid_frames": 0,
        "committed_frames": 0,
        "uncommitted_tail_frames": 0,
        "distinct_pages": 0,
        "frames_in_file": 0,
        "stops_because": None,
        "evidence_label": "unvalidated",
    }
    if not wal.is_file() or wal.is_symlink():
        return out
    out["wal_present"] = True
    data = wal.read_bytes()
    if len(data) < WAL_HEADER:
        out["stops_because"] = "file shorter than WAL header"
        return out
    magic, version, page_size, ckpt_seq, salt1, salt2, ck1, ck2 = struct.unpack(">IIIIIIII", data[:WAL_HEADER])
    endian = WAL_MAGICS.get(magic)
    if endian is None or page_size < 512 or page_size & (page_size - 1):
        out["stops_because"] = "bad WAL magic or page size"
        return out
    s0, s1 = _wal_checksum(data[:24], 0, 0, endian)
    if (s0, s1) != (ck1, ck2):
        out["stops_because"] = "WAL header checksum mismatch"
        return out
    out.update(valid_header=True, page_size=page_size, checkpoint_sequence=ckpt_seq, format_version=version)
    frame_len = WAL_FRAME_HEADER + page_size
    out["frames_in_file"] = (len(data) - WAL_HEADER) // frame_len
    pages: set[int] = set()
    valid = committed = 0
    last_commit_pages: set[int] = set()
    last_commit_size = 0
    pos = WAL_HEADER
    while pos + frame_len <= len(data):
        fh = data[pos : pos + WAL_FRAME_HEADER]
        pgno, dbsize, fs1, fs2, c1, c2 = struct.unpack(">IIIIII", fh)
        if (fs1, fs2) != (salt1, salt2) or pgno == 0:
            out["stops_because"] = "salt mismatch (stale frames from an earlier WAL generation)"
            break
        s0, s1 = _wal_checksum(fh[:8], s0, s1, endian)
        s0, s1 = _wal_checksum(data[pos + WAL_FRAME_HEADER : pos + frame_len], s0, s1, endian)
        if (s0, s1) != (c1, c2):
            out["stops_because"] = "frame checksum mismatch (corrupt or torn write)"
            break
        valid += 1
        pages.add(pgno)
        if dbsize:
            committed = valid
            last_commit_pages = set(pages)
            last_commit_size = dbsize
        pos += frame_len
    else:
        out["stops_because"] = "end of file"
    out.update(
        valid_frames=valid,
        committed_frames=committed,
        uncommitted_tail_frames=valid - committed,
        distinct_pages=len(last_commit_pages),
        last_commit_db_pages=last_commit_size,
        evidence_label="validated" if valid else "unvalidated",
    )
    return out


def materialize_wal_copy(db_path: Path | str, workdir: Path | str) -> dict[str, Any]:
    """Copy ``db`` (+ ``-wal``) into ``workdir`` and fold the WAL into the *copy*. The original is never opened for writing.

    ``open_sqlite_readonly`` uses ``immutable=1`` which ignores the WAL, so committed-but-uncheckpointed
    messages would otherwise be invisible to every analysis.
    """
    src = Path(db_path)
    work = Path(workdir)
    work.mkdir(parents=True, exist_ok=True)
    target = work / src.name
    shutil.copyfile(src, target)
    wal_src = src.with_name(src.name + "-wal")
    info: dict[str, Any] = {"path": str(target), "wal_merged": False}
    if wal_src.is_file() and not wal_src.is_symlink():
        shutil.copyfile(wal_src, work / (src.name + "-wal"))
        conn = sqlite3.connect(target)
        try:
            row = conn.execute("PRAGMA wal_checkpoint(TRUNCATE);").fetchone()
            info["wal_merged"] = True
            info["checkpoint_result"] = {"busy": row[0], "log_frames": row[1], "checkpointed": row[2]} if row else None
        except sqlite3.DatabaseError as exc:
            info["wal_error"] = str(exc)
        finally:
            conn.close()
    return info


# --------------------------------------------------------------------------------------------------
# Freelist remnants (what "deleted but not yet overwritten" means, without over-claiming)
# --------------------------------------------------------------------------------------------------
def analyze_freelist(db_path: Path | str, carve: bool = False, max_strings: int = 100) -> dict[str, Any]:
    hdr = read_sqlite_header(db_path)
    res: dict[str, Any] = {
        "free_pages": 0,
        "pages_with_remnants": 0,
        "remnant_bytes": 0,
        "carved_strings": [],
        "evidence_label": "fragment",
        "note": "Fragments from freed pages: unstructured, not attributable to a message, sender or time.",
    }
    if not hdr.get("is_sqlite") or not hdr.get("page_size_valid"):
        return res
    ps, trunk, declared = hdr["page_size"], hdr["freelist_trunk_page"], hdr["freelist_page_count"]
    total_pages = hdr["actual_page_count"]
    free: list[int] = []
    seen: set[int] = set()
    with Path(db_path).open("rb") as fh:
        while trunk and trunk not in seen and 0 < trunk <= total_pages and len(free) <= declared + 1:
            seen.add(trunk)
            fh.seek((trunk - 1) * ps)
            page = fh.read(ps)
            if len(page) < 8:
                break
            nxt, leaves = struct.unpack(">II", page[:8])
            leaves = min(leaves, (ps - 8) // 4)
            free.append(trunk)
            free.extend(
                n for n in struct.unpack(f">{leaves}I", page[8 : 8 + 4 * leaves]) if 0 < n <= total_pages
            )
            trunk = nxt
        res["free_pages"] = len(free)
        for pgno in free:
            fh.seek((pgno - 1) * ps)
            data = fh.read(ps)
            if pgno in seen:  # trunk pages: skip the 8+4n bytes of bookkeeping
                leaves = struct.unpack(">I", data[4:8])[0]
                data = data[8 + 4 * min(leaves, (ps - 8) // 4) :]
            nonzero = len(data) - data.count(0)
            if nonzero:
                res["pages_with_remnants"] += 1
                res["remnant_bytes"] += nonzero
            if carve and len(res["carved_strings"]) < max_strings:
                for m in _PRINTABLE_RUN.finditer(data):
                    if len(res["carved_strings"]) >= max_strings:
                        break
                    res["carved_strings"].append(
                        {
                            "page": pgno,
                            "offset": m.start(),
                            "text": m.group().decode("utf-8", errors="replace")[:200],
                            "confidence": "low",
                            "evidence_label": "fragment",
                        }
                    )
    return res


# --------------------------------------------------------------------------------------------------
# Schema identification and validation
# --------------------------------------------------------------------------------------------------
def identify_schema(conn: sqlite3.Connection) -> dict[str, Any]:
    tables: dict[str, list[str]] = {}
    for (name,) in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"):
        if _SAFE_IDENT_RE.match(name):
            cols = [r[1] for r in conn.execute(f"PRAGMA table_info({_quote_ident(name)});")]  # nosec B608
            tables[name] = cols
    canon = "|".join(f"{t}({','.join(sorted(c))})" for t, c in sorted(tables.items()))
    lower = {t.lower() for t in tables}
    if "message" in lower and ("chat" in lower or "jid" in lower):
        family, note = "whatsapp-modern", "Normalised schema (message/chat/jid tables)."
    elif "messages" in lower and ("chat_list" in lower or "chat" in lower):
        family, note = "whatsapp-legacy", "Legacy schema (messages/chat_list tables)."
    elif lower & {"message", "messages"}:
        family, note = "generic-message-table", "A message table exists but the surrounding WhatsApp tables were not recognised."
    else:
        family, note = "unknown", "No message table recognised."
    user_version = conn.execute("PRAGMA user_version;").fetchone()[0]
    return {
        "family": family,
        "note": note,
        "table_count": len(tables),
        "schema_fingerprint_sha256": hashlib.sha256(canon.encode()).hexdigest(),
        "user_version": user_version,
        "app_version_claim": "none: the WhatsApp app version cannot be derived reliably from the schema alone",
    }


def validate_database(path: Path | str, full_integrity: bool = True) -> dict[str, Any]:
    """Run real checks. ``status == 'validated'`` is only returned when every executed check passed."""
    p = Path(path)
    hdr = read_sqlite_header(p)
    checks: list[dict[str, Any]] = []
    if not hdr.get("is_sqlite"):
        return {"status": "not_sqlite", "header": hdr, "checks": checks, "evidence_label": "unvalidated"}

    def add(name: str, ok: bool, detail: str = "") -> None:
        checks.append({"check": name, "passed": ok, "detail": detail})

    add("page_size_valid", bool(hdr["page_size_valid"]), str(hdr["page_size"]))
    add("not_truncated", not hdr["truncated"], f"size={hdr['file_size']} expected={hdr['expected_size']}")
    add("no_partial_trailing_page", not hdr["partial_page_at_end"])
    status = "validated"
    try:
        conn = open_sqlite_readonly(p)
    except (sqlite3.DatabaseError, ValueError, OSError) as exc:
        return {"status": "corrupt", "header": hdr, "checks": checks + [{"check": "open", "passed": False, "detail": str(exc)}], "evidence_label": "unvalidated"}
    try:
        try:
            quick = [r[0] for r in conn.execute("PRAGMA quick_check;")]
            add("quick_check", quick == ["ok"], "; ".join(quick[:3]))
            if full_integrity:
                integ = [r[0] for r in conn.execute("PRAGMA integrity_check;")]
                add("integrity_check", integ == ["ok"], "; ".join(integ[:3]))
            fk = conn.execute("PRAGMA foreign_key_check;").fetchall()
            add("foreign_key_check", not fk, f"{len(fk)} violation(s)")
            schema = identify_schema(conn)
        except sqlite3.DatabaseError as exc:
            add("readable", False, str(exc))
            schema = None
    finally:
        conn.close()
    if any(not c["passed"] for c in checks):
        status = "truncated" if hdr["truncated"] else "corrupt"
    return {
        "status": status,
        "header": hdr,
        "schema": schema,
        "checks": checks,
        "evidence_label": "validated" if status == "validated" else "unvalidated",
    }


# --------------------------------------------------------------------------------------------------
# Message identity, reconciliation, gaps
# --------------------------------------------------------------------------------------------------
_COLS = {
    "id": ("_id", "id"),
    "key": ("key_id", "message_id"),
    "text": ("text_data", "data", "text", "content", "body"),
    "ts": ("timestamp", "sort_timestamp", "created_at", "date"),
    "from_me": ("from_me", "key_from_me"),
    "chat": ("chat_row_id", "key_remote_jid", "chat_jid"),
    "sender": ("sender_jid_raw_string", "remote_resource", "sender", "author", "key_remote_jid"),
}


def _message_table(conn: sqlite3.Connection) -> tuple[str, dict[str, str]] | None:
    names = {r[0].lower(): r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    for cand in ("message", "messages", "chat_messages"):
        if cand in names and _SAFE_IDENT_RE.match(names[cand]):
            real = names[cand]
            cols = {r[1].lower(): r[1] for r in conn.execute(f"PRAGMA table_info({_quote_ident(real)});") if _SAFE_IDENT_RE.match(r[1])}  # nosec B608
            mapping = {k: next((cols[c] for c in opts if c in cols), "") for k, opts in _COLS.items()}
            return real, mapping
    return None


def iter_messages(conn: sqlite3.Connection) -> Iterator[dict[str, Any]]:
    """Stream *every* message row (no silent limit) with a stable identity.

    Identity prefers WhatsApp's ``key_id`` (+ direction), which survives restore/renumbering; local ``_id`` does not.
    Without ``key_id`` a content signature (timestamp, direction, text hash) is used and labelled lower confidence.
    """
    found = _message_table(conn)
    if not found:
        return
    table, m = found
    select = ", ".join(f"{_quote_ident(m[k])} AS {k}" if m[k] else f"NULL AS {k}" for k in _COLS)
    cur = conn.execute(f"SELECT rowid AS _rowid, {select} FROM {_quote_ident(table)};")  # nosec B608
    for r in cur:
        text = r["text"] if isinstance(r["text"], str) else ("" if r["text"] is None else str(r["text"]))
        text_hash = hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()
        ts = _to_epoch_seconds(r["ts"])
        from_me = 1 if r["from_me"] in (1, "1", True) else 0
        if r["key"] not in (None, ""):
            key, basis, conf = f"k:{r['key']}|{from_me}", "key_id", "high"
        else:
            key, basis, conf = f"c:{int(ts or 0)}|{from_me}|{text_hash[:16]}", "content_signature", "medium"
        yield {
            "rowid": r["_rowid"],
            "key": key,
            "identity_basis": basis,
            "identity_confidence": conf,
            "timestamp": ts,
            "from_me": from_me,
            "sender": None if r["sender"] is None else str(r["sender"]),
            "text_sha256": text_hash,
            "has_text": bool(text),
        }


def _index(db_path: Path, limit: int) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
    conn = open_sqlite_readonly(db_path)
    try:
        index: dict[str, dict[str, Any]] = {}
        dup = 0
        total = 0
        for rec in iter_messages(conn):
            total += 1
            if total > limit:
                raise ValueError(f"Database has more than {limit} messages; refusing a silently partial comparison")
            if rec["key"] in index:
                dup += 1
                continue
            index[rec["key"]] = rec
        return index, {"rows": total, "unique_keys": len(index), "duplicate_key_rows": dup}
    finally:
        conn.close()


def _fetch_text(db_path: Path, rowid: int, cap: int = 500) -> str | None:
    conn = open_sqlite_readonly(db_path)
    try:
        found = _message_table(conn)
        if not found:
            return None
        table, m = found
        if not m["text"]:
            return None
        row = conn.execute(f"SELECT {_quote_ident(m['text'])} FROM {_quote_ident(table)} WHERE rowid = ?;", (rowid,)).fetchone()  # nosec B608
        if row is None or row[0] is None:
            return None
        return str(row[0])[:cap]
    finally:
        conn.close()


def reconcile_snapshots(
    older: Path | str,
    newer: Path | str,
    sample_limit: int = 200,
    max_records: int = MAX_RECONCILE_RECORDS,
    older_label: str | None = None,
    newer_label: str | None = None,
) -> dict[str, Any]:
    """Reconcile two accessible SQLite snapshots by stable message identity (full scan, no hidden cap)."""
    a_path, b_path = Path(older), Path(newer)
    a, a_stats = _index(a_path, max_records)
    b, b_stats = _index(b_path, max_records)
    only_a = a.keys() - b.keys()
    only_b = b.keys() - a.keys()
    both = a.keys() & b.keys()
    modified = [k for k in both if a[k]["text_sha256"] != b[k]["text_sha256"]]
    if not only_a and not only_b and not modified:
        relation = "identical"
    elif only_b and not only_a:
        relation = "incremental_superset"
    elif only_a and not only_b:
        relation = "subset_or_older"
    else:
        relation = "diverged"
    a_ref = {"label": older_label or a_path.name, "sha256": sha256_file(a_path)}
    b_ref = {"label": newer_label or b_path.name, "sha256": sha256_file(b_path)}

    def removed_sample() -> list[dict[str, Any]]:
        out = []
        for k in sorted(only_a, key=lambda x: a[x]["timestamp"] or 0)[:sample_limit]:
            r = a[k]
            out.append(
                {
                    "key": k,
                    "identity_confidence": r["identity_confidence"],
                    "timestamp_utc": _iso(r["timestamp"]),
                    "from_me": bool(r["from_me"]),
                    "sender": r["sender"],
                    "text": _fetch_text(a_path, r["rowid"]),
                    "text_sha256": r["text_sha256"],
                    "evidence_label": "exact_copy",
                    "confidence": "high" if r["identity_confidence"] == "high" else "medium",
                    "source": {**a_ref, "rowid": r["rowid"]},
                    "caveat": "Absent from the newer snapshot: could be a user deletion, disappearing message or partial backup.",
                }
            )
        return out

    return {
        "older": {**a_ref, **a_stats},
        "newer": {**b_ref, **b_stats},
        "relationship": relation,
        "counts": {
            "only_in_older": len(only_a),
            "only_in_newer": len(only_b),
            "in_both": len(both),
            "modified_same_identity": len(modified),
        },
        "removed_since_older_sample": removed_sample(),
        "modified_sample": [
            {"key": k, "older_rowid": a[k]["rowid"], "newer_rowid": b[k]["rowid"], "timestamp_utc": _iso(a[k]["timestamp"])}
            for k in modified[:sample_limit]
        ],
        "sample_limit": sample_limit,
        "limitations": LIMITATIONS,
    }


def analyze_id_gaps(db_path: Path | str, max_ranges: int = 100) -> dict[str, Any]:
    """Find holes in the message row-id sequence. Evidence label ``inferred``: rows existed, content unknown."""
    conn = open_sqlite_readonly(db_path)
    try:
        found = _message_table(conn)
        if not found:
            return {"table": None, "gaps": [], "missing_rows": 0, "evidence_label": "inferred"}
        table, _ = found
        ranges: list[list[int]] = []
        prev = None
        missing = 0
        total = 0
        for (rid,) in conn.execute(f"SELECT rowid FROM {_quote_ident(table)} ORDER BY rowid;"):  # nosec B608
            total += 1
            if prev is not None and rid > prev + 1:
                missing += rid - prev - 1
                if len(ranges) < max_ranges:
                    ranges.append([prev + 1, rid - 1])
            prev = rid
        return {
            "table": table,
            "rows": total,
            "gaps": ranges,
            "missing_rows": missing,
            "evidence_label": "inferred",
            "note": "Gaps show that rows were removed or never written. Their content is NOT in this database.",
        }
    finally:
        conn.close()


# --------------------------------------------------------------------------------------------------
# Chronology and orchestration
# --------------------------------------------------------------------------------------------------
def _iso(ts: float | None) -> str | None:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC") if ts else None


def _chronology_key(p: Path) -> tuple[float, str]:
    m = _DATE_IN_NAME.search(p.name)
    if m:
        try:
            return datetime.strptime(m.group("d"), "%Y-%m-%d").replace(tzinfo=timezone.utc).timestamp(), "filename_date"
        except ValueError:
            pass
    return p.stat().st_mtime, "file_mtime"


def analyze_backup_set(paths: list[Path | str], allowed_root: Path | str | None = None) -> dict[str, Any]:
    """Validate, order and reconcile a set of user-owned backup files. Never reports 'healthy' without executed checks."""
    files = [validate_safe_path(p, allowed_root=allowed_root, must_exist=True, allow_symlinks=False) for p in paths]
    items: list[dict[str, Any]] = []
    seen_hash: dict[str, str] = {}
    workdir = Path(tempfile.mkdtemp(prefix="wre_intel_"))
    try:
        for f in files:
            digest = sha256_file(f)
            order_ts, order_basis = _chronology_key(f)
            item: dict[str, Any] = {
                "name": f.name,
                "path": str(f),
                "size": f.stat().st_size,
                "sha256": digest,
                "chronology_utc": _iso(order_ts),
                "chronology_basis": order_basis,
                "_order": order_ts,
                "duplicate_of": seen_hash.get(digest),
            }
            seen_hash.setdefault(digest, f.name)
            if read_sqlite_header(f).get("is_sqlite"):
                wal = analyze_wal(f)
                item["wal"] = wal
                work_db = f
                if wal["wal_present"]:
                    merged = materialize_wal_copy(f, workdir / digest[:12])
                    work_db = Path(merged["path"])
                    item["wal_merge"] = merged
                item["validation"] = validate_database(work_db)
                item["status"] = item["validation"]["status"]
                item["freelist"] = analyze_freelist(work_db)
                if item["status"] == "validated":
                    item["id_gaps"] = analyze_id_gaps(work_db)
                    item["_work_db"] = work_db
            else:
                info = inspect_backup_file(f, digest)
                item["status"] = "encrypted_unvalidated" if info.get("encrypted") else "unrecognized"
                item["format"] = info.get("encryption_format")
                item["note"] = "Encrypted: contents cannot be validated without a user-authorised key." if info.get("encrypted") else "Not a recognised backup or database."
            items.append(item)

        items.sort(key=lambda i: i["_order"])
        pairs: list[dict[str, Any]] = []
        usable = [i for i in items if i.get("_work_db") and not i["duplicate_of"]]
        for older, newer in zip(usable, usable[1:]):
            pairs.append(reconcile_snapshots(older["_work_db"], newer["_work_db"], older_label=older["name"], newer_label=newer["name"]))
        for i in items:
            i.pop("_order", None)
            i.pop("_work_db", None)
    finally:
        shutil.rmtree(workdir, ignore_errors=True)

    validated = sum(1 for i in items if i["status"] == "validated")
    overall = "all_validated" if items and validated == len(items) else ("partially_validated" if validated else "not_validated")
    return {
        "generated_at": datetime.now(tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "overall_status": overall,
        "counts": {"files": len(items), "validated": validated, "duplicates": sum(1 for i in items if i["duplicate_of"])},
        "chronology": items,
        "adjacent_reconciliations": pairs,
        "limitations": LIMITATIONS,
    }
