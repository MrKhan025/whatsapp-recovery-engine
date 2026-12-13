"""Tamper-evident chain-of-custody log (`wtk/custody.py`) — v3.0, phase 6.

An append-only JSON-Lines file in which every entry embeds the SHA-256 of the previous entry
(a hash chain), optionally authenticated with an HMAC key. Editing, deleting or re-ordering any
entry **in the middle** of the log is detected by :func:`verify_log`.

Honest limits:
* A hash chain is *tamper-evident*, not tamper-proof. Whoever can rewrite the whole file can rebuild
  a consistent chain unless an HMAC key is used and kept elsewhere.
* Removing entries from the **end** is only detectable if you recorded the head hash externally
  (pass ``expected_head`` to :func:`verify_log`).
* This is a record-keeping aid, not independently validated forensic certification.
Never put message text, keys or tokens into ``details``.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .security import normalize_signing_key, sha256_file

GENESIS = "0" * 64
_LOCK = threading.Lock()
_SENSITIVE = ("key", "token", "password", "secret", "message", "text", "body")


def _canonical(entry: dict[str, Any]) -> bytes:
    return json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _entry_hash(entry: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical(entry)).hexdigest()


def _scrub(details: dict[str, Any] | None) -> dict[str, Any]:
    clean: dict[str, Any] = {}
    for k, v in (details or {}).items():
        clean[str(k)] = "[REDACTED]" if any(s in str(k).lower() for s in _SENSITIVE) else (v if isinstance(v, (str, int, float, bool, type(None))) else str(v))
    return clean


def read_log(log_path: Path | str) -> list[dict[str, Any]]:
    p = Path(log_path)
    if not p.is_file():
        return []
    entries = []
    for n, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
        if line.strip():
            try:
                entries.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise ValueError(f"Custody log line {n} is not valid JSON") from exc
    return entries


def append_entry(
    log_path: Path | str,
    action: str,
    actor: str,
    details: dict[str, Any] | None = None,
    evidence_file: Path | str | None = None,
    signing_key: str | bytes | None = None,
) -> dict[str, Any]:
    """Append one custody event. ``evidence_file`` (optional) is hashed (SHA-256) and recorded by name, not content."""
    if not action.strip() or not actor.strip():
        raise ValueError("action and actor are required")
    key = normalize_signing_key(signing_key)
    path = Path(log_path)
    with _LOCK:
        entries = read_log(path)
        entry: dict[str, Any] = {
            "seq": len(entries) + 1,
            "timestamp_utc": datetime.now(tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "action": action.strip()[:120],
            "actor": actor.strip()[:120],
            "details": _scrub(details),
            "prev_hash": entries[-1]["entry_hash"] if entries else GENESIS,
        }
        if evidence_file is not None:
            ev = Path(evidence_file)
            entry["evidence"] = {"name": ev.name, "size": ev.stat().st_size, "sha256": sha256_file(ev)}
        entry["entry_hash"] = _entry_hash(entry)
        if key:
            entry["hmac_sha256"] = hmac.new(key, entry["entry_hash"].encode(), hashlib.sha256).hexdigest()
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, sort_keys=True, ensure_ascii=False) + "\n")
    return entry


def verify_log(
    log_path: Path | str,
    signing_key: str | bytes | None = None,
    expected_head: str | None = None,
) -> dict[str, Any]:
    entries = read_log(log_path)
    key = normalize_signing_key(signing_key)
    prev = GENESIS
    problems: list[dict[str, Any]] = []
    for idx, e in enumerate(entries, 1):
        body = {k: v for k, v in e.items() if k not in ("entry_hash", "hmac_sha256")}
        if e.get("seq") != idx:
            problems.append({"seq": idx, "problem": "sequence number out of order or entry missing"})
        if e.get("prev_hash") != prev:
            problems.append({"seq": idx, "problem": "prev_hash does not match previous entry (entry removed, edited or re-ordered)"})
        if not hmac.compare_digest(_entry_hash(body), str(e.get("entry_hash", ""))):
            problems.append({"seq": idx, "problem": "entry content does not match its hash (edited)"})
        if key:
            expected = hmac.new(key, str(e.get("entry_hash", "")).encode(), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expected, str(e.get("hmac_sha256", ""))):
                problems.append({"seq": idx, "problem": "HMAC missing or invalid"})
        prev = e.get("entry_hash", "")
    head = entries[-1]["entry_hash"] if entries else GENESIS
    head_ok = None if expected_head is None else hmac.compare_digest(head, expected_head)
    if head_ok is False:
        problems.append({"seq": len(entries), "problem": "head hash differs from the externally recorded value (tail entries removed or altered)"})
    return {
        "valid": not problems,
        "entries": len(entries),
        "head_hash": head,
        "head_matches_expected": head_ok,
        "hmac_checked": bool(key),
        "problems": problems,
        "note": "Tamper-evident only. Record head_hash somewhere independent to detect truncation of the end of the log.",
    }
