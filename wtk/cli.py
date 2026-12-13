"""Command-Line Interface (`wtk/cli.py`) for WhatsApp Recovery Engine v3.0."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

import uvicorn

from .adb import generate_device_compatibility_report, get_android_guidance
from .backup_analyzer import reconcile_message_ids
from .backup_intel import analyze_backup_set
from .custody import append_entry, verify_log
from .chat_analyzer import (
    compare_chat_databases,
    inspect_chat_database,
    parse_chat_export,
    reconstruct_conversation_history,
)
from .engine import compare_snapshots, load_snapshot, preview_recovery_operation, verified_export, verify_certificate
from .reports import generate_all_scan_reports, write_html_forensic_report, write_json, write_verification_certificate
from .sample_bootstrap import ensure_sample_data
from .scanner import scan_tree
from .security import audit_dependencies, encrypt_export_bundle, generate_access_token, validate_bind_host


def main(argv: list[str] | None = None) -> int:
    """Main CLI entry point for `python main.py` and `python -m wtk`."""
    args_list = list(sys.argv[1:] if argv is None else argv)
    if not args_list:
        args_list = ["serve"]

    parser = argparse.ArgumentParser(
        prog="python main.py",
        description="WhatsApp Recovery Engine v3.0 — Professional Digital Forensics & Backup Recovery Platform",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="Scan an accessible directory and generate forensic reports")
    s.add_argument("pos_source", nargs="?", default=None, help="Directory to scan (positional or --source)")
    s.add_argument("--source", dest="opt_source", default=None, help="Directory to scan in read-only mode")
    s.add_argument("--output", "--report-dir", dest="output", default="./reports", help="Output directory for generated reports")

    c = sub.add_parser("compare", help="Compare two saved scan JSON snapshots")
    c.add_argument("old", help="Older snapshot JSON path")
    c.add_argument("new", help="Newer snapshot JSON path")

    db = sub.add_parser("inspect-db", help="Inspect an accessible SQLite chat database in read-only mode")
    db.add_argument("path", help="Path to SQLite database file")

    db_cmp = sub.add_parser("compare-db", help="Compare two accessible SQLite chat database snapshots")
    db_cmp.add_argument("old_db", help="Older SQLite database path")
    db_cmp.add_argument("new_db", help="Newer SQLite database path")

    rec = sub.add_parser("reconstruct-chats", help="Reconstruct unified conversation history across multiple SQLite backups")
    rec.add_argument("db_paths", nargs="+", help="Chronologically ordered SQLite database paths (oldest to newest)")

    rid = sub.add_parser("reconcile-ids", help="Reconcile numeric message IDs and detect sequence gaps across SQLite backups")
    rid.add_argument("db_paths", nargs="+", help="One or more SQLite database paths")

    exp = sub.add_parser("parse-export", help="Parse a TXT, JSON, or HTML chat export")
    exp.add_argument("path", help="Path to chat export file")

    ver = sub.add_parser("verify-export", help="Copy files safely and verify SHA-256 and SHA-512 checksums")
    ver.add_argument("--source", required=True, help="Source root directory")
    ver.add_argument("--destination", required=True, help="Destination directory outside source")
    ver.add_argument("--preview", action="store_true", help="Preview operation without copying bytes")
    ver.add_argument("files", nargs="+", help="Files to copy and verify")

    enc = sub.add_parser("encrypt-bundle", help="Encrypt a forensic export file/bundle with AES-256-GCM")
    enc.add_argument("input_path", help="Path to input file/archive")
    enc.add_argument("output_path", help="Path for encrypted .wre3enc output")
    enc.add_argument("--passphrase", required=True, help="Encryption passphrase (minimum 12 characters)")

    sub.add_parser("adb-check", help="Check connected ADB devices and Android guidance")
    sub.add_parser("device-compat", help="Generate Android/Termux/ADB device compatibility diagnostics")
    sa = sub.add_parser("security-audit", help="Run local security and dependency posture check")
    sa.add_argument("--strict", action="store_true", help="Exit with status 1 if any finding is reported")

    ab = sub.add_parser("analyze-backups", help="Deep SQLite/WAL validation, freelist & key_id reconciliation")
    ab.add_argument("paths", nargs="+", help="Backup / database files (user-owned copies)")
    ab.add_argument("--out", default=None, help="Write JSON report to this file (owner-only 0600)")

    ca = sub.add_parser("custody-add", help="Append an entry to a tamper-evident JSONL chain-of-custody log")
    ca.add_argument("--log", required=True)
    ca.add_argument("--action", required=True)
    ca.add_argument("--actor", required=True)
    ca.add_argument("--evidence", default=None, help="Optional evidence file to hash (SHA-256 recorded, never content)")
    ca.add_argument("--key", default=None, help="Optional HMAC key (>=16 bytes)")

    cv = sub.add_parser("custody-verify", help="Verify a tamper-evident JSONL chain-of-custody log")
    cv.add_argument("--log", required=True)
    cv.add_argument("--key", default=None)
    cv.add_argument("--head", default=None, help="Externally recorded head hash to detect tail truncation")

    vc = sub.add_parser("verify-certificate", help="Re-verify a verification-certificate.json (digests, HMAC, files)")
    vc.add_argument("certificate", help="Path to verification-certificate.json")
    vc.add_argument("--key", default=None, help="HMAC signing key used when the certificate was issued")
    vc.add_argument("--no-files", action="store_true", help="Skip re-hashing the exported files")

    init_s1 = sub.add_parser("init-sample", help="Generate synthetic zero-PII sample data in ./sample-data")
    init_s1.add_argument("--target", default=None, help="Optional target directory for sample snapshots")

    init_s2 = sub.add_parser("init-samples", help="Alias for init-sample")
    init_s2.add_argument("--target", default=None, help="Optional target directory for sample snapshots")

    srv = sub.add_parser("serve", help="Start the local responsive web dashboard (default)")
    srv.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    srv.add_argument("--port", type=int, default=8000, help="Bind port (default: 8000)")
    srv.add_argument(
        "--allow-remote",
        action="store_true",
        help="Permit a non-loopback bind. Forces token authentication; an access token is printed at start-up.",
    )

    args = parser.parse_args(args_list)
    default_sample_dir = Path(__file__).resolve().parent.parent / "sample-data"

    if args.command in ("init-sample", "init-samples"):
        target_dir = Path(args.target) if getattr(args, "target", None) else default_sample_dir
        root = ensure_sample_data(target_dir)
        print(f"Sample data initialized at: {root}")
        return 0

    if args.command == "scan":
        scan_source = args.opt_source or args.pos_source
        if not scan_source:
            parser.error("scan requires a source directory (pass positional path or --source PATH)")
        ensure_sample_data(default_sample_dir)
        report = scan_tree(scan_source)
        out = Path(args.output)
        stamp = time.strftime("%Y%m%d-%H%M%S")
        snap_path = write_json(report, out, f"scan-{stamp}.json")
        generated = generate_all_scan_reports(report, out)
        html_path = write_html_forensic_report(report, out / "forensic-report.html")
        generated["html"] = html_path
        print(f"Snapshot: {snap_path}")
        for k, v in generated.items():
            print(f"Report [{k}]: {v}")
        summary = {k: v for k, v in report.items() if k not in ("entries", "chat_exports", "chat_databases")}
        print(json.dumps(summary, indent=2))
        return 0

    if args.command == "compare":
        print(json.dumps(compare_snapshots(load_snapshot(args.old), load_snapshot(args.new)), indent=2))
        return 0

    if args.command == "inspect-db":
        print(json.dumps(inspect_chat_database(Path(args.path)), indent=2))
        return 0

    if args.command == "compare-db":
        print(json.dumps(compare_chat_databases(Path(args.old_db), Path(args.new_db)), indent=2))
        return 0

    if args.command == "reconstruct-chats":
        print(json.dumps(reconstruct_conversation_history([Path(p) for p in args.db_paths]), indent=2))
        return 0

    if args.command == "reconcile-ids":
        print(json.dumps(reconcile_message_ids([Path(p) for p in args.db_paths]), indent=2))
        return 0

    if args.command == "parse-export":
        print(json.dumps(parse_chat_export(Path(args.path)), indent=2))
        return 0

    if args.command == "verify-export":
        if args.preview:
            print(json.dumps(preview_recovery_operation(args.source, args.files, args.destination), indent=2))
        else:
            res = verified_export(args.source, args.files, args.destination)
            certs = write_verification_certificate(res, Path(args.destination))
            print(json.dumps({**res, "certificates": {k: str(v) for k, v in certs.items()}}, indent=2))
        return 0

    if args.command == "encrypt-bundle":
        print(json.dumps(encrypt_export_bundle(args.input_path, args.output_path, args.passphrase), indent=2))
        return 0

    if args.command == "adb-check":
        print(json.dumps(get_android_guidance(), indent=2))
        return 0

    if args.command == "device-compat":
        print(json.dumps(generate_device_compatibility_report(), indent=2))
        return 0

    if args.command == "security-audit":
        report = audit_dependencies()
        print(json.dumps(report, indent=2))
        return 1 if (args.strict and report["findings"]) else 0

    if args.command == "analyze-backups":
        report = analyze_backup_set([Path(x) for x in args.paths])
        text = json.dumps(report, indent=2, ensure_ascii=False)
        if args.out:
            from .security import write_private_file
            write_private_file(args.out, text)
            print(f"Report written to {args.out} (overall_status: {report['overall_status']})")
        else:
            print(text)
        return 0 if report["overall_status"] == "all_validated" else 2

    if args.command == "custody-add":
        entry = append_entry(args.log, args.action, args.actor, evidence_file=args.evidence, signing_key=args.key)
        print(json.dumps({"seq": entry["seq"], "entry_hash": entry["entry_hash"]}, indent=2))
        return 0

    if args.command == "custody-verify":
        outcome = verify_log(args.log, signing_key=args.key, expected_head=args.head)
        print(json.dumps(outcome, indent=2))
        return 0 if outcome["valid"] else 1

    if args.command == "verify-certificate":
        cert = json.loads(Path(args.certificate).read_text(encoding="utf-8"))
        outcome = verify_certificate(cert, signing_key=args.key, check_files=not args.no_files)
        print(json.dumps(outcome, indent=2))
        return 0 if outcome["valid"] else 1

    if args.command == "serve":
        try:
            bind_host = validate_bind_host(args.host, allow_remote=args.allow_remote)
        except ValueError as exc:
            parser.error(str(exc))
        ensure_sample_data(default_sample_dir)
        os.environ["WRE_BIND_HOST"] = bind_host
        token_line = ""
        if args.allow_remote:
            token = os.environ.get("WRE_ACCESS_TOKEN") or generate_access_token()
            os.environ["WRE_ALLOW_REMOTE"] = "1"
            os.environ["WRE_ACCESS_TOKEN"] = token
            token_line = f"  Access token (send as X-WRE-Bootstrap): {token}\n"
        print("==========================================================")
        print("  WhatsApp Recovery Engine v3.0 — Forensic Dashboard      ")
        print(f"  URL: http://{bind_host}:{args.port}")
        if token_line:
            print("  REMOTE MODE: authentication is enforced and cannot be disabled.")
            print(token_line, end="")
        print("  Press Ctrl+C to stop the server.                        ")
        print("==========================================================")
        uvicorn.run("wtk.api:app", host=bind_host, port=args.port, reload=False, server_header=False)
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
