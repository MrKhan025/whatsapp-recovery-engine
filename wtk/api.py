"""FastAPI Backend (`wtk/api.py`) for WhatsApp Recovery Engine v3.0."""

from __future__ import annotations

import json
import os
import tempfile
import time
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from . import __version__
from .adb import device_check, generate_device_compatibility_report, get_android_guidance, plan_resumable_transfer
from .backup_intel import analyze_backup_set
from .backup_analyzer import analyze_backup_chronology, generate_backup_compatibility_report, reconcile_message_ids
from .chat_analyzer import (
    analyze_deleted_candidates,
    compare_chat_databases,
    generate_missing_records_report,
    reconstruct_conversation_history,
    export_chat_records,
    inspect_chat_database,
    link_chat_media,
    match_contacts,
    parse_chat_export,
    parse_contacts_file,
    search_chat_messages,
)
from .decryptor import decrypt_backup_with_user_key, inspect_crypt_header
from .engine import (
    compare_multiple_snapshots,
    compare_snapshots,
    preview_recovery_operation,
    verified_export,
)
from .estimator import estimate_recovery_readiness
from .evidence import EVIDENCE_LEDGER
from .forensic_ai import generate_forensic_findings, summarize_conversation
from .i18n import get_text
from .media_engine import MEDIA_MIME, batch_process_media, filter_media_entries, generate_media_thumbnail, inspect_media_metadata
from .reports import (
    generate_all_scan_reports,
    write_backup_comparison_report,
    write_forensic_bundle,
    write_html_forensic_report,
    write_json,
    write_verification_certificate,
)
from .sample_bootstrap import ensure_sample_data
from .scanner import is_within, scan_tree
from .media_engine import preview_disposition
from .security import (
    AUDIT_LOG,
    SESSION_MANAGER,
    audit_dependencies,
    encrypt_export_bundle,
    ensure_private_dir,
    generate_access_token,
    parse_allowed_hosts,
    validate_safe_path,
)
from .verification import verify_certificate
from .web_security import LocalGuardMiddleware

app = FastAPI(
    title="WhatsApp Recovery Engine v3.0",
    version=__version__,
    description="Professional Digital Forensics & Backup Recovery Platform.",
)

BASE = Path(__file__).resolve().parent.parent


def _writable_sample_dir() -> Path:
    """Sample data lives next to the code when writable; read-only installs (Docker) fall back to a private dir."""
    configured = os.environ.get("WRE_SAMPLE_DIR")
    candidates = [Path(configured)] if configured else [BASE / "sample-data", Path.home() / ".wte-samples"]
    for candidate in candidates:
        try:
            return ensure_sample_data(candidate)
        except OSError:
            continue
    return ensure_sample_data(Path(tempfile.mkdtemp(prefix="wre-samples-")))


SAMPLE_DATA_DIR = _writable_sample_dir()
REPORT_DIR = ensure_private_dir(Path(os.environ.get("WRE_REPORT_DIR") or (Path.home() / ".wte-reports")))

# --- request guard -------------------------------------------------------------------------------
_ALLOW_REMOTE = os.environ.get("WRE_ALLOW_REMOTE") == "1"
ACCESS_TOKEN: str | None = None
if _ALLOW_REMOTE:
    ACCESS_TOKEN = os.environ.get("WRE_ACCESS_TOKEN") or generate_access_token()
    SESSION_MANAGER.configure_remote(ACCESS_TOKEN)
ALLOWED_HOSTS = parse_allowed_hosts(os.environ.get("WRE_ALLOWED_HOSTS"), os.environ.get("WRE_BIND_HOST"))
EXTRA_ORIGINS = {o.strip() for o in os.environ.get("WRE_ALLOWED_ORIGINS", "").split(",") if o.strip()}
RATE_LIMIT_PER_MIN = int(os.environ.get("WRE_RATE_LIMIT_PER_MIN", "240"))
app.add_middleware(
    LocalGuardMiddleware,
    allowed_hosts=ALLOWED_HOSTS,
    session_manager=SESSION_MANAGER,
    extra_origins=EXTRA_ORIGINS,
    rate_limit_per_minute=RATE_LIMIT_PER_MIN,
)

LAST_REPORT: dict[str, Any] | None = None
LAST_COMPARISON: dict[str, Any] | None = None
LAST_DB_COMPARISON: dict[str, Any] | None = None
LAST_VERIFICATION: dict[str, Any] | None = None
SCAN_HISTORY: list[dict[str, Any]] = []


def _allowed_roots() -> list[Path]:
    roots = [SAMPLE_DATA_DIR.resolve(), REPORT_DIR.resolve()]
    if LAST_REPORT and LAST_REPORT.get("source"):
        try:
            roots.append(Path(LAST_REPORT["source"]).resolve())
        except OSError:
            return roots
    return roots


def _check_within_allowed(target: Path) -> bool:
    return any(is_within(target, r) for r in _allowed_roots())


@app.get("/api/status")
def status(x_wre_token: str | None = Header(default=None)) -> dict[str, Any]:
    """Return service health and posture. Unauthenticated callers get a minimal answer when auth is enforced."""
    if SESSION_MANAGER.enforce_auth and not SESSION_MANAGER.verify_request(token=x_wre_token):
        return {"status": "ok", "version": __version__, "auth_enforced": True, "offline": True}
    ensure_sample_data(SAMPLE_DATA_DIR)
    return {
        "status": "ok",
        "offline": True,
        "version": __version__,
        "adb": device_check(),
        "sample_data_path": str(SAMPLE_DATA_DIR),
        "sample_snapshot_v1": str(SAMPLE_DATA_DIR / "snapshot_v1"),
        "sample_snapshot_v2": str(SAMPLE_DATA_DIR / "snapshot_v2"),
        "security": audit_dependencies(BASE),
        "auth_enforced": SESSION_MANAGER.enforce_auth,
        "remote_mode": SESSION_MANAGER.locked,
    }


@app.post("/api/auth/session")
def create_auth_session(
    payload: dict[str, Any] | None = None,
    x_wre_token: str | None = Header(default=None),
    x_csrf_token: str | None = Header(default=None),
    x_wre_bootstrap: str | None = Header(default=None),
) -> dict[str, Any]:
    """Create a local operator session. When enforcement is on this needs the bootstrap token or a live session."""
    if not SESSION_MANAGER.authorize_session_creation(x_wre_token, x_csrf_token, x_wre_bootstrap):
        AUDIT_LOG.log("auth_session_denied", status="denied")
        raise HTTPException(401, "Valid access token or session required to create a session")
    body = payload or {}
    label = str(body.get("label", "local-operator"))
    session = SESSION_MANAGER.create_session(label=label, ttl_seconds=body.get("ttl_seconds"))
    AUDIT_LOG.log("auth_session_created", status="ok", details={"label": session["label"], "expires_at": session["expires_at"]})
    return session


@app.post("/api/auth/policy")
def set_auth_policy(
    payload: dict[str, Any],
    x_wre_token: str | None = Header(default=None),
    x_csrf_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """Enable (always allowed) or disable (needs a valid session; refused in remote mode) token enforcement."""
    enforce = bool(payload.get("enforce_auth", False))
    if not SESSION_MANAGER.set_enforcement(enforce, x_wre_token, x_csrf_token):
        AUDIT_LOG.log("auth_policy_change_denied", status="denied")
        raise HTTPException(403, "Authentication enforcement can only be relaxed by an authenticated session, and never in remote mode")
    AUDIT_LOG.log("auth_policy_updated", status="ok", details={"enforce_auth": SESSION_MANAGER.enforce_auth})
    session = SESSION_MANAGER.create_session(label="policy-session") if enforce and SESSION_MANAGER.enforce_auth else None
    return {"enforce_auth": SESSION_MANAGER.enforce_auth, "session": session}


@app.get("/api/audit-log")
def get_audit_log() -> dict[str, Any]:
    """Return the secret-free operational audit trail."""
    return {"events": AUDIT_LOG.get_events(limit=100)}


@app.get("/api/i18n/{lang}")
def language(lang: str) -> dict[str, Any]:
    """Return localized dictionary for English ('en'), Hindi ('hi'), or Urdu ('ur')."""
    return get_text(lang)


@app.get("/api/android-guidance")
def android_guidance() -> dict[str, Any]:
    """Return Termux setup commands, Android scoped-storage guidance, and ADB diagnostics."""
    return get_android_guidance()


@app.get("/api/security-audit")
def security_audit() -> dict[str, Any]:
    """Return local security and dependency posture report."""
    return audit_dependencies(BASE)


@app.post("/api/scan")
def scan(payload: dict[str, Any]) -> dict[str, Any]:
    """Scan a user-authorized directory in read-only mode, register evidence, and generate forensic reports."""
    global LAST_REPORT
    ensure_sample_data(SAMPLE_DATA_DIR)
    source = payload.get("source")
    enable_ai = bool(payload.get("enable_ai", True))
    if not isinstance(source, str) or not source.strip():
        raise HTTPException(400, "A source directory is required")
    try:
        safe_dir = validate_safe_path(source, must_exist=True, allow_symlinks=False)
        report = scan_tree(safe_dir, enable_ai=enable_ai)
        stamp = f"{time.strftime('%Y%m%d-%H%M%S')}-{len(SCAN_HISTORY) + 1:03d}"
        snap_file = write_json(report, REPORT_DIR, f"scan-{stamp}.json")
        generate_all_scan_reports(report, REPORT_DIR)
        LAST_REPORT = report

        # Automatically register discovered backup candidates in the Evidence Ledger
        for entry in report.get("entries", []):
            if entry.get("kind") == "backup_candidate":
                try:
                    EVIDENCE_LEDGER.register_evidence(
                        entry["path"],
                        category=entry.get("encryption_format") or "sqlite_database",
                        notes=f"Auto-registered during scan {stamp}",
                    )
                except ValueError:
                    continue

        SCAN_HISTORY.append({
            "timestamp": report.get("timestamp", stamp),
            "source": report["source"],
            "snapshot_file": snap_file.name,
            "snapshot_path": str(snap_file),
            "files_scanned": report["files_scanned"],
            "media_count": report["media_count"],
            "backup_candidates": report["backup_candidates"],
            "readiness": report.get("recovery_estimate", {}).get("readiness", "Low"),
        })
        AUDIT_LOG.log(
            "directory_scan_completed",
            status="ok",
            details={"files_scanned": report["files_scanned"], "media_count": report["media_count"]},
        )
        return {
            **report,
            "entries": report["entries"][:1500],
            "history": SCAN_HISTORY[-25:],
            "evidence_summary": EVIDENCE_LEDGER.list_state(),
        }
    except (ValueError, OSError) as exc:
        AUDIT_LOG.log("directory_scan_failed", status="error", details={"reason": str(exc)})
        raise HTTPException(400, str(exc)) from exc


@app.get("/api/history")
def get_history() -> dict[str, Any]:
    """Return recent scan history from the current session."""
    return {"history": list(reversed(SCAN_HISTORY[-30:]))}


@app.get("/api/snapshots")
def snapshots() -> dict[str, Any]:
    """List saved scan snapshots available for comparison."""
    seen: dict[str, dict[str, Any]] = {}
    for p in sorted(REPORT_DIR.glob("scan-*.json"))[-40:]:
        try:
            st = p.stat()
            seen[str(p)] = {
                "name": p.name,
                "path": str(p),
                "modified": int(st.st_mtime),
                "size": st.st_size,
            }
        except OSError:
            continue
    for item in SCAN_HISTORY[-40:]:
        sp = item.get("snapshot_path")
        if sp and sp not in seen:
            p = Path(sp)
            if p.exists():
                st = p.stat()
                seen[sp] = {
                    "name": p.name,
                    "path": sp,
                    "modified": int(st.st_mtime),
                    "size": st.st_size,
                }
    return {"snapshots": list(seen.values())}


@app.post("/api/compare")
def compare(payload: dict[str, Any]) -> dict[str, Any]:
    """Compare two or more saved scan snapshots and write a backup comparison report."""
    global LAST_COMPARISON
    try:
        snapshot_paths = payload.get("snapshots")
        if isinstance(snapshot_paths, list) and len(snapshot_paths) >= 2:
            loaded = []
            for raw_p in snapshot_paths:
                p = validate_safe_path(raw_p, allowed_root=REPORT_DIR, must_exist=True)
                loaded.append(json.loads(p.read_text(encoding="utf-8")))
            multi_diff = compare_multiple_snapshots(loaded)
            write_backup_comparison_report(multi_diff["net_comparison"], REPORT_DIR)
            write_forensic_bundle(REPORT_DIR)
            LAST_COMPARISON = multi_diff["net_comparison"]
            AUDIT_LOG.log("multi_snapshot_comparison", status="ok", details={"count": len(loaded)})
            return multi_diff

        old_raw = payload.get("old", "")
        new_raw = payload.get("new", "")
        if not isinstance(old_raw, str) or not isinstance(new_raw, str):
            raise ValueError("old and new snapshot paths are required")
        old = validate_safe_path(old_raw, allowed_root=REPORT_DIR, must_exist=True)
        new = validate_safe_path(new_raw, allowed_root=REPORT_DIR, must_exist=True)
        old_data = json.loads(old.read_text(encoding="utf-8"))
        new_data = json.loads(new.read_text(encoding="utf-8"))
        diff = compare_snapshots(old_data, new_data)
        diff["updated_readiness"] = estimate_recovery_readiness(new_data, snapshot_comparison=diff)
        diff["forensic_ai"] = generate_forensic_findings(new_data, snapshot_comparison=diff)
        write_backup_comparison_report(diff, REPORT_DIR)
        write_forensic_bundle(REPORT_DIR)
        LAST_COMPARISON = diff
        AUDIT_LOG.log("snapshot_comparison", status="ok", details=diff["summary"])
        return diff
    except (ValueError, OSError, json.JSONDecodeError, KeyError, RecursionError) as exc:
        raise HTTPException(400, str(exc)) from exc


@app.post("/api/backup/inspect-crypt")
def api_inspect_crypt(payload: dict[str, Any]) -> dict[str, Any]:
    """Inspect format-specific CRYPT12/14/15 header metadata without decrypting."""
    raw_path = payload.get("path", "")
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise HTTPException(400, "Encrypted backup path is required")
    try:
        target = validate_safe_path(raw_path, must_exist=True, allow_symlinks=False)
        if not _check_within_allowed(target):
            raise ValueError("Backup file must be inside the scanned directory or sample data")
        return inspect_crypt_header(target)
    except (ValueError, OSError) as exc:
        raise HTTPException(400, str(exc)) from exc


@app.post("/api/backup/decrypt-key")
def api_decrypt_with_key(payload: dict[str, Any]) -> dict[str, Any]:
    """Decrypt a user-owned .crypt12/.crypt14/.crypt15 backup using a user-supplied key."""
    encrypted_path = payload.get("encrypted_path", "")
    key_input = payload.get("key", "")
    if not isinstance(encrypted_path, str) or not encrypted_path.strip() or not isinstance(key_input, str) or not key_input.strip():
        raise HTTPException(400, "Both encrypted_path and user key are required")
    try:
        target = validate_safe_path(encrypted_path, must_exist=True, allow_symlinks=False)
        if not _check_within_allowed(target):
            raise ValueError("Backup file must be inside the scanned directory or sample data")
        out_db = REPORT_DIR / f"decrypted-{target.stem}.db"
        res = decrypt_backup_with_user_key(target, key_input.strip(), out_db, allow_key_path=False)
        AUDIT_LOG.log("authorized_key_decryption", status="ok", details={"format": res["format"], "key": "[REDACTED]"})
        return res
    except (ValueError, RuntimeError, OSError) as exc:
        AUDIT_LOG.log("authorized_key_decryption_failed", status="error", details={"key": "[REDACTED]"})
        raise HTTPException(400, str(exc)) from exc


@app.post("/api/chat/inspect-db")
def api_inspect_db(payload: dict[str, Any]) -> dict[str, Any]:
    """Inspect an accessible SQLite chat database in read-only mode."""
    raw_path = payload.get("path", "")
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise HTTPException(400, "Database path is required")
    try:
        target = validate_safe_path(raw_path, must_exist=True, allow_symlinks=False)
        if not _check_within_allowed(target):
            raise ValueError("Database must be inside the scanned directory or sample data")
        return inspect_chat_database(target, sample_limit=200)
    except (ValueError, OSError) as exc:
        raise HTTPException(400, str(exc)) from exc


@app.post("/api/chat/link-media")
def api_link_chat_media(payload: dict[str, Any]) -> dict[str, Any]:
    """Cross-reference SQLite message_media rows against scanned media files on disk."""
    raw_path = payload.get("path", "")
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise HTTPException(400, "Database path is required")
    entries = LAST_REPORT.get("entries", []) if LAST_REPORT else []
    try:
        target = validate_safe_path(raw_path, must_exist=True, allow_symlinks=False)
        if not _check_within_allowed(target):
            raise ValueError("Database must be inside the scanned directory or sample data")
        return link_chat_media(target, entries)
    except (ValueError, OSError) as exc:
        raise HTTPException(400, str(exc)) from exc


@app.post("/api/chat/parse-export")
def api_parse_export(payload: dict[str, Any]) -> dict[str, Any]:
    """Parse a TXT, JSON, or HTML chat export file in read-only mode."""
    raw_path = payload.get("path", "")
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise HTTPException(400, "Chat export file path is required")
    try:
        target = validate_safe_path(raw_path, must_exist=True, allow_symlinks=False)
        if not _check_within_allowed(target):
            raise ValueError("Chat export file must be inside the scanned directory or sample data")
        return parse_chat_export(target, max_messages=1000)
    except (ValueError, OSError) as exc:
        raise HTTPException(400, str(exc)) from exc


def _collect_current_messages(file_path: str | None = None) -> list[dict[str, Any]]:
    messages: list[dict[str, Any]] = []
    if isinstance(file_path, str) and file_path.strip():
        target = validate_safe_path(file_path, must_exist=True, allow_symlinks=False)
        if not _check_within_allowed(target):
            raise ValueError("Target file must be inside the scanned directory or sample data")
        if target.suffix.lower() in (".db", ".sqlite", ".sqlite3"):
            db_info = inspect_chat_database(target, sample_limit=2000)
            messages = db_info.get("sample_messages", [])
        else:
            exp_info = parse_chat_export(target, max_messages=2000)
            messages = exp_info.get("messages", [])
    elif LAST_REPORT is not None:
        for db in LAST_REPORT.get("chat_databases", []):
            for m in db.get("sample_messages", []):
                messages.append({**m, "source_file": db.get("name", "db")})
        for exp in LAST_REPORT.get("chat_exports", []):
            for m in exp.get("messages", []):
                messages.append({**m, "source_file": exp.get("name", "export")})
    else:
        raise ValueError("Run a scan first or specify an accessible file path")
    return messages


@app.post("/api/chat/search")
def api_search_chat(payload: dict[str, Any]) -> dict[str, Any]:
    """Search messages across accessible DBs or exports by keyword, sender, and date range."""
    try:
        messages = _collect_current_messages(payload.get("path"))
        contact_file = payload.get("contact_file")
        if isinstance(contact_file, str) and contact_file.strip():
            c_target = validate_safe_path(contact_file, must_exist=True, allow_symlinks=False)
            if not _check_within_allowed(c_target):
                raise ValueError("Contact file must be inside the scanned directory or sample data")
            cmap = parse_contacts_file(c_target)
            messages = match_contacts(messages, cmap)

        return search_chat_messages(
            messages,
            query=payload.get("query", ""),
            sender=payload.get("sender", ""),
            date_from=payload.get("date_from"),
            date_to=payload.get("date_to"),
            limit=300,
        )
    except (ValueError, OSError) as exc:
        raise HTTPException(400, str(exc)) from exc


@app.post("/api/chat/export")
def api_export_chat(payload: dict[str, Any]) -> dict[str, Any]:
    """Export searched or accessible chat messages to JSON, CSV, HTML, or PDF preserving IDs & timestamps."""
    fmt = str(payload.get("format", "json")).lower().strip().lstrip(".")
    try:
        messages = _collect_current_messages(payload.get("path"))
        filtered = search_chat_messages(
            messages,
            query=payload.get("query", ""),
            sender=payload.get("sender", ""),
            date_from=payload.get("date_from"),
            date_to=payload.get("date_to"),
            limit=1000,
        )["results"]
        out_file = export_chat_records(filtered, REPORT_DIR, fmt=fmt)
        return {
            "format": fmt,
            "exported_count": len(filtered),
            "file_name": out_file.name,
            "path": str(out_file),
            "download_url": f"/api/report/chat-{fmt}",
        }
    except (ValueError, OSError) as exc:
        raise HTTPException(400, str(exc)) from exc


@app.post("/api/chat/compare-db")
def api_compare_db(payload: dict[str, Any]) -> dict[str, Any]:
    """Compare two accessible SQLite chat database snapshots at the message record level."""
    global LAST_DB_COMPARISON
    old_raw = payload.get("old_db", "")
    new_raw = payload.get("new_db", "")
    if not isinstance(old_raw, str) or not isinstance(new_raw, str) or not old_raw.strip() or not new_raw.strip():
        raise HTTPException(400, "Both old_db and new_db paths are required")
    try:
        old_p = validate_safe_path(old_raw, must_exist=True, allow_symlinks=False)
        new_p = validate_safe_path(new_raw, must_exist=True, allow_symlinks=False)
        if not _check_within_allowed(old_p) or not _check_within_allowed(new_p):
            raise ValueError("Database paths must be inside the scanned directory or sample data")
        res = compare_chat_databases(old_p, new_p)
        LAST_DB_COMPARISON = res
        return res
    except (ValueError, OSError) as exc:
        raise HTTPException(400, str(exc)) from exc


@app.post("/api/media/filter")
def api_filter_media(payload: dict[str, Any]) -> dict[str, Any]:
    """Filter media entries from the latest scan by category, size, date, corrupt, duplicate, or orphaned flag."""
    if LAST_REPORT is None:
        raise HTTPException(400, "Run a scan first")
    entries = LAST_REPORT.get("entries", [])
    filtered = filter_media_entries(
        entries,
        category=payload.get("category"),
        min_size=payload.get("min_size"),
        max_size=payload.get("max_size"),
        date_from=payload.get("date_from"),
        date_to=payload.get("date_to"),
        query=payload.get("query"),
        only_corrupt=bool(payload.get("only_corrupt", False)),
        only_duplicates=bool(payload.get("only_duplicates", False)),
        only_orphaned=bool(payload.get("only_orphaned", False)),
    )
    return {"count": len(filtered), "entries": filtered[:1000]}


@app.post("/api/media/thumbnail")
def api_generate_thumbnail(payload: dict[str, Any]) -> dict[str, Any]:
    """Generate a safe thumbnail in the report workspace without modifying the source media file."""
    if LAST_REPORT is None:
        raise HTTPException(400, "Run a scan first")
    raw_path = payload.get("path", "")
    try:
        candidate = validate_safe_path(raw_path, must_exist=True, allow_symlinks=False)
        allowed = {Path(e["path"]).resolve() for e in LAST_REPORT["entries"] if e.get("kind") == "media"}
        if candidate not in allowed:
            raise ValueError("Thumbnail generation is restricted to media in the latest scan")
        return generate_media_thumbnail(candidate, REPORT_DIR / "thumbnails")
    except (ValueError, OSError) as exc:
        raise HTTPException(400, str(exc)) from exc


@app.get("/api/preview")
def preview(path: str) -> FileResponse:
    """Stream an accessible media file from the latest scan with strict MIME validation."""
    if LAST_REPORT is None:
        raise HTTPException(400, "Run a scan first")
    try:
        candidate = validate_safe_path(path, must_exist=True, allow_symlinks=False)
    except ValueError as exc:
        raise HTTPException(403, str(exc)) from exc

    root = Path(LAST_REPORT["source"]).resolve()
    allowed = {
        Path(e["path"]).resolve()
        for e in LAST_REPORT["entries"]
        if e.get("kind") == "media"
    }
    suffix = candidate.suffix.lower()
    if candidate not in allowed or not is_within(candidate, root) or suffix not in MEDIA_MIME:
        raise HTTPException(403, "Preview is restricted to supported media in the latest scan")

    return FileResponse(
        candidate,
        media_type=MEDIA_MIME[suffix],
        content_disposition_type=preview_disposition(MEDIA_MIME[suffix]),
        headers={"Content-Security-Policy": "default-src 'none'; sandbox", "X-Content-Type-Options": "nosniff"},
    )


@app.post("/api/export/preview")
def api_export_preview(payload: dict[str, Any]) -> dict[str, Any]:
    """Preview a recovery export operation (checking collisions and byte totals) before copying files."""
    if LAST_REPORT is None:
        raise HTTPException(400, "Run a scan first")
    paths = payload.get("paths")
    destination = payload.get("destination")
    if not isinstance(paths, list) or not isinstance(destination, str) or not destination.strip():
        raise HTTPException(400, "paths and destination are required")
    try:
        return preview_recovery_operation(LAST_REPORT["source"], paths, destination)
    except (ValueError, OSError) as exc:
        raise HTTPException(400, str(exc)) from exc


@app.post("/api/export")
def export(payload: dict[str, Any]) -> dict[str, Any]:
    """Export selected media files to a separate directory, verify SHA-256 and SHA-512 checksums, and issue a certificate."""
    global LAST_VERIFICATION
    if LAST_REPORT is None:
        raise HTTPException(400, "Run a scan first")
    paths = payload.get("paths")
    destination = payload.get("destination")
    signing_key = payload.get("signing_key")
    if not isinstance(paths, list) or not isinstance(destination, str) or not destination.strip():
        raise HTTPException(400, "paths and destination are required")
    try:
        allowed = {e["path"] for e in LAST_REPORT["entries"] if e.get("kind") == "media"}
        if any(p not in allowed for p in paths):
            raise ValueError("Select media from the latest scan only")
        result = verified_export(LAST_REPORT["source"], paths, destination, signing_key=signing_key)
        write_verification_certificate(result, REPORT_DIR)
        write_forensic_bundle(REPORT_DIR)
        LAST_VERIFICATION = result
        AUDIT_LOG.log(
            "verified_media_export",
            status="ok",
            details={"verified_count": result["verified_count"], "certificate_id": result["certificate_id"]},
        )
        return result
    except (ValueError, OSError) as exc:
        raise HTTPException(400, str(exc)) from exc


@app.post("/api/verify/certificate")
def api_verify_certificate(payload: dict[str, Any]) -> dict[str, Any]:
    """Independently re-verify an export certificate (manifest digests, optional HMAC key, destination files)."""
    cert = payload.get("certificate")
    if cert is None and LAST_VERIFICATION is not None:
        cert = LAST_VERIFICATION
    if not isinstance(cert, dict):
        raise HTTPException(400, "Provide a 'certificate' object or run a verified export first")
    try:
        return verify_certificate(cert, signing_key=payload.get("signing_key"), check_files=bool(payload.get("check_files", True)))
    except (ValueError, OSError) as exc:
        raise HTTPException(400, str(exc)) from exc


@app.get("/api/evidence")
def api_get_evidence() -> dict[str, Any]:
    """Return registered evidence items, chain-of-custody records, and export history."""
    return EVIDENCE_LEDGER.list_state()


@app.post("/api/evidence/register")
def api_register_evidence(payload: dict[str, Any]) -> dict[str, Any]:
    """Register a file from the scanned source or sample data as a tracked forensic evidence item."""
    raw_path = payload.get("path", "")
    category = str(payload.get("category", "forensic_artifact"))
    notes = str(payload.get("notes", ""))
    try:
        target = validate_safe_path(raw_path, must_exist=True, allow_symlinks=False)
        if not _check_within_allowed(target):
            raise ValueError("Evidence file must reside inside an authorized scanned folder")
        rec = EVIDENCE_LEDGER.register_evidence(target, category=category, notes=notes)
        AUDIT_LOG.log("evidence_registered", status="ok", details={"evidence_id": rec["evidence_id"]})
        return rec
    except (ValueError, OSError) as exc:
        raise HTTPException(400, str(exc)) from exc


@app.post("/api/evidence/verify")
def api_verify_evidence(payload: dict[str, Any]) -> dict[str, Any]:
    """Re-verify both SHA-256 and SHA-512 of a registered evidence item."""
    evid_id = str(payload.get("evidence_id", ""))
    try:
        return EVIDENCE_LEDGER.verify_evidence_integrity(evid_id)
    except ValueError as exc:
        raise HTTPException(404, str(exc)) from exc


@app.post("/api/evidence/manifest")
def api_generate_evidence_manifest(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    """Generate a signed (HMAC-SHA256) or checksum-verified Evidence Manifest."""
    body = payload or {}
    signing_key = body.get("signing_key")
    manifest = EVIDENCE_LEDGER.generate_signed_manifest(signing_key=signing_key)
    write_json(manifest, REPORT_DIR, "evidence-manifest.json")
    AUDIT_LOG.log(
        "evidence_manifest_generated",
        status="ok",
        details={"manifest_id": manifest["manifest_id"], "mode": manifest["verification_mode"]},
    )
    return manifest


@app.post("/api/ai/analyze")
def api_ai_analyze(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    """Run local offline AI-assisted forensic analysis and conversation summarization."""
    if LAST_REPORT is None:
        raise HTTPException(400, "Run a scan first")
    body = payload or {}
    enabled = bool(body.get("enabled", True))
    messages = _collect_current_messages()
    conv_summary = summarize_conversation(messages, enabled=enabled)
    findings = generate_forensic_findings(
        LAST_REPORT,
        snapshot_comparison=LAST_COMPARISON,
        db_comparison=LAST_DB_COMPARISON,
        enabled=enabled,
    )
    return {
        "conversation_summary": conv_summary,
        "forensic_findings": findings,
    }


@app.get("/api/report/{kind}")
def download_report(kind: str) -> FileResponse:
    """Download generated forensic reports and exports."""
    file_map = {
        "pdf": "recovery-report.pdf",
        "html": "forensic-report.html",
        "json": "recovery-scan.json",
        "csv": "file-inventory.csv",
        "media": "media-recovery-report.json",
        "db-health": "database-health-report.json",
        "comparison": "backup-comparison-report.json",
        "certificate-json": "verification-certificate.json",
        "certificate-pdf": "verification-certificate.pdf",
        "manifest": "evidence-manifest.json",
        "bundle": "forensic-evidence-bundle.zip",
        "chat-json": "chat-records-export.json",
        "chat-csv": "chat-records-export.csv",
        "chat-html": "chat-records-export.html",
        "chat-pdf": "chat-records-export.pdf",
    }
    if kind not in file_map:
        raise HTTPException(404, "Unknown report type")
    if kind == "html" and LAST_REPORT is not None:
        write_html_forensic_report(LAST_REPORT, REPORT_DIR / "forensic-report.html", evidence_state=EVIDENCE_LEDGER.list_state(), comparison=LAST_COMPARISON)
    if kind == "bundle" and LAST_REPORT is not None:
        write_html_forensic_report(LAST_REPORT, REPORT_DIR / "forensic-report.html", evidence_state=EVIDENCE_LEDGER.list_state(), comparison=LAST_COMPARISON)
        write_forensic_bundle(REPORT_DIR)
    path = REPORT_DIR / file_map[kind]
    if not path.exists():
        raise HTTPException(
            404,
            f"Report '{kind}' has not been generated yet. Run the corresponding scan, comparison, or verification first.",
        )
    return FileResponse(path, filename=path.name)


# ---------------------------------------------------------------------------
def _validate_allowed_file(raw_path: str) -> Path:
    try:
        safe = validate_safe_path(raw_path, must_exist=True, allow_symlinks=False)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    if not _check_within_allowed(safe):
        raise HTTPException(403, "Path is outside the allowed scan or sample directories")
    return safe

# v3.0 Endpoints — Backup Intelligence, Reconstruction, Media, Forensic Center & ADB
# ---------------------------------------------------------------------------



@app.post("/api/backups/analyze")
def api_analyze_backups(payload: dict[str, Any]) -> dict[str, Any]:
    """Deep v3.0 backup intelligence: SQLite header/truncation, validated WAL merge, freelist & key_id reconciliation."""
    raw_paths = payload.get("paths")
    if not isinstance(raw_paths, list) or not raw_paths or len(raw_paths) > 50 or not all(isinstance(x, str) for x in raw_paths):
        raise HTTPException(400, "Provide 'paths': a list of 1-50 file paths")
    targets = [_validate_allowed_file(raw) for raw in raw_paths]
    try:
        report = analyze_backup_set(targets)
    except (ValueError, OSError) as exc:
        raise HTTPException(400, str(exc)) from exc
    AUDIT_LOG.log("backup_set_analyzed", status="ok", details={"files": len(targets), "overall": report["overall_status"]})
    return report

@app.get("/api/backup/chronology")
def api_backup_chronology() -> dict[str, Any]:
    """Return chronological backup ordering, incremental detection, and compatibility matrix."""
    if LAST_REPORT is None:
        raise HTTPException(400, "Run a scan first")
    entries = LAST_REPORT.get("entries", [])
    return {
        "chronology": analyze_backup_chronology(entries),
        "compatibility_report": generate_backup_compatibility_report(entries),
    }


@app.post("/api/backup/reconcile-ids")
def api_reconcile_ids(payload: dict[str, Any]) -> dict[str, Any]:
    """Reconcile message IDs and detect sequence gaps across one or more SQLite backups."""
    raw_paths = payload.get("db_paths") or []
    if not isinstance(raw_paths, list) or not raw_paths:
        raise HTTPException(400, "Provide a non-empty 'db_paths' list")
    validated = [_validate_allowed_file(p) for p in raw_paths[:10]]
    return reconcile_message_ids(validated)


@app.post("/api/chat/reconstruct")
def api_chat_reconstruct(payload: dict[str, Any]) -> dict[str, Any]:
    """Reconstruct unified conversation history across multiple accessible SQLite backup copies."""
    raw_paths = payload.get("db_paths") or []
    if not isinstance(raw_paths, list) or not raw_paths:
        raise HTTPException(400, "Provide a non-empty 'db_paths' list")
    validated = [_validate_allowed_file(p) for p in raw_paths[:10]]
    return reconstruct_conversation_history(validated)


@app.post("/api/chat/deleted-candidates")
def api_deleted_candidates(payload: dict[str, Any]) -> dict[str, Any]:
    """Analyze SQLite freelist pages, WAL frames, ID gaps, and older backups for deleted-record candidates."""
    latest_raw = payload.get("latest_db_path")
    if not latest_raw:
        raise HTTPException(400, "'latest_db_path' is required")
    latest = _validate_allowed_file(latest_raw)
    older_raw = payload.get("older_db_paths") or []
    older = [_validate_allowed_file(p) for p in older_raw[:10]] if isinstance(older_raw, list) else []
    return analyze_deleted_candidates(latest, older_db_paths=older or None)


@app.post("/api/chat/missing-report")
def api_missing_records_report(payload: dict[str, Any]) -> dict[str, Any]:
    """Generate a missing message ID, time gap, and missing attachment report."""
    raw_paths = payload.get("db_paths") or []
    if not isinstance(raw_paths, list) or not raw_paths:
        raise HTTPException(400, "Provide a non-empty 'db_paths' list")
    validated = [_validate_allowed_file(p) for p in raw_paths[:10]]
    media_entries = LAST_REPORT.get("entries", []) if LAST_REPORT else []
    return generate_missing_records_report(validated, media_entries=media_entries)


@app.post("/api/media/batch")
def api_media_batch(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    """Paginated media batch view with corruption taxonomy and large-file flagging."""
    if LAST_REPORT is None:
        raise HTTPException(400, "Run a scan first")
    body = payload or {}
    return batch_process_media(
        LAST_REPORT.get("entries", []),
        page=int(body.get("page", 1)),
        page_size=int(body.get("page_size", 50)),
        max_file_bytes=int(body["max_file_bytes"]) if body.get("max_file_bytes") else None,
    )


@app.post("/api/media/metadata")
def api_media_metadata(payload: dict[str, Any]) -> dict[str, Any]:
    """Inspect extended metadata, dimensions, EXIF drift, and corruption class of a single media file."""
    raw_path = payload.get("path")
    if not raw_path:
        raise HTTPException(400, "'path' is required")
    safe = _validate_allowed_file(raw_path)
    return inspect_media_metadata(safe)


@app.post("/api/evidence/notes")
def api_add_evidence_note(payload: dict[str, Any]) -> dict[str, Any]:
    """Add a timestamped investigator note to the forensic evidence ledger."""
    try:
        entry = EVIDENCE_LEDGER.add_investigator_note(
            note=str(payload.get("note", "")),
            operator=str(payload.get("operator", "local-investigator")),
            evidence_id=payload.get("evidence_id") or None,
            category=str(payload.get("category", "observation")),
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    AUDIT_LOG.log("investigator_note_added", status="ok", details={"note_id": entry["note_id"]})
    return entry


@app.post("/api/evidence/acquisition")
def api_record_acquisition(payload: dict[str, Any]) -> dict[str, Any]:
    """Record a source acquisition provenance log entry."""
    source_path = str(payload.get("source_path", "")).strip()
    if not source_path:
        raise HTTPException(400, "'source_path' is required")
    entry = EVIDENCE_LEDGER.record_acquisition_log(
        source_path=source_path,
        method=str(payload.get("method", "local_read_only_scan")),
        operator=str(payload.get("operator", "local-investigator")),
        device_serial=str(payload.get("device_serial", "")),
        sha256=str(payload.get("sha256", "")),
        notes=str(payload.get("notes", "")),
    )
    AUDIT_LOG.log("acquisition_logged", status="ok", details={"acquisition_id": entry["acquisition_id"]})
    return entry


@app.get("/api/evidence/events")
def api_search_evidence_events(
    q: str = "",
    event_type: str | None = None,
    evidence_id: str | None = None,
    limit: int = 100,
) -> dict[str, Any]:
    """Search unified forensic event history (chain-of-custody, acquisitions, exports, notes)."""
    events = EVIDENCE_LEDGER.search_events(query=q, event_type=event_type, evidence_id=evidence_id, limit=limit)
    return {"count": len(events), "events": events}


@app.get("/api/adb/compatibility")
def api_adb_compatibility() -> dict[str, Any]:
    """Return Android/Termux/ADB device compatibility diagnostics."""
    return generate_device_compatibility_report()


@app.post("/api/adb/resume-plan")
def api_adb_resume_plan(payload: dict[str, Any]) -> dict[str, Any]:
    """Plan interrupted-transfer recovery by comparing current scan inventory against a destination folder."""
    if LAST_REPORT is None:
        raise HTTPException(400, "Run a scan first")
    dest_raw = payload.get("destination")
    if not dest_raw:
        raise HTTPException(400, "'destination' is required")
    dest_path = validate_safe_path(dest_raw, must_exist=False, allow_symlinks=False)
    return plan_resumable_transfer(LAST_REPORT.get("entries", []), dest_path)


@app.post("/api/export/encrypt")
def api_encrypt_export(payload: dict[str, Any]) -> dict[str, Any]:
    """Encrypt the generated forensic evidence ZIP bundle with an AES-256-GCM passphrase."""
    passphrase = str(payload.get("passphrase", ""))
    if len(passphrase) < 12:
        raise HTTPException(400, "Passphrase must be at least 12 characters")
    bundle_path = REPORT_DIR / "forensic-evidence-bundle.zip"
    if not bundle_path.exists():
        if LAST_REPORT is not None:
            write_forensic_bundle(REPORT_DIR)
        else:
            raise HTTPException(404, "No forensic bundle exists yet; run a scan first.")
    out_path = REPORT_DIR / "forensic-evidence-bundle.zip.wre3enc"
    result = encrypt_export_bundle(bundle_path, out_path, passphrase)
    AUDIT_LOG.log("encrypted_bundle_created", status="ok", details={"size": result["size"]})
    return result


app.mount("/", StaticFiles(directory=BASE / "web", html=True), name="web")

