"""Advanced Forensic Reporting & Evidence Bundle Engine (`wtk/reports.py`) for v2.0.

Generates all 8 forensic report and evidence formats:
1. PDF Reports (`recovery-report.pdf`)
2. JSON Reports (`recovery-scan.json`)
3. CSV File Inventories (`file-inventory.csv`)
4. Backup Comparison Reports (`backup-comparison-report.json`)
5. Media Recovery Reports (`media-recovery-report.json`)
6. Database Health Reports (`database-health-report.json`)
7. Recovery Verification & Evidence Certificates (`verification-certificate.json` & `.pdf`)
8. Complete Forensic Evidence Bundle (`forensic-evidence-bundle.zip` with `SHA256SUMS.txt` & `SHA512SUMS.txt`)
"""

from __future__ import annotations

import csv
import io
import json
import os
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas

from .security import dual_checksum_file, ensure_private_dir, sanitize_csv_cell, write_private_file

STANDARD_LIMITATIONS = [
    "Offline-first inventory and analysis only: no telemetry, cloud upload, or external network calls.",
    "CRYPT12, CRYPT14, and CRYPT15 encrypted backups have distinct header layouts and key derivations and are never brute-forced.",
    "Deleted messages or media that do not exist in any accessible database, export, or snapshot cannot be recovered.",
    "Removed files in snapshot comparisons indicate absence from the newer scan, not guaranteed recoverability.",
    "Android scoped-storage and app sandbox restrictions are strictly respected.",
]


def _utc_now() -> str:
    return datetime.now(tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def write_json(report: dict[str, Any], output: Path | str, filename: str = "recovery-scan.json") -> Path:
    """Write a structured JSON forensic report to `output / filename`."""
    out_dir = Path(output)
    ensure_private_dir(out_dir)
    enriched = {
        "report_generated_at": _utc_now(),
        **report,
        "limitations": report.get("limitations", STANDARD_LIMITATIONS),
    }
    target = out_dir / filename
    write_private_file(target, json.dumps(enriched, indent=2, ensure_ascii=False))
    return target


def write_csv_inventory(report: dict[str, Any], output: Path | str, filename: str = "file-inventory.csv") -> Path:
    """Write a complete CSV file inventory with SHA-256 and SHA-512 checksums, categories, and flags."""
    out_dir = Path(output)
    ensure_private_dir(out_dir)
    target = out_dir / filename

    entries = report.get("entries", [])
    dup_hashes = {
        g.get("sha256")
        for g in report.get("duplicate_analysis", {}).get("groups", [])
        if g.get("sha256")
    }

    fieldnames = [
        "name",
        "relative_path",
        "path",
        "kind",
        "category",
        "size_bytes",
        "modified_timestamp",
        "modified_iso",
        "reconstructed_date",
        "timestamp_drift_detected",
        "sha256",
        "sha512",
        "mime",
        "corrupt",
        "orphaned",
        "is_duplicate",
        "encrypted",
        "sqlite_integrity",
        "warnings",
    ]
    buf = io.StringIO(newline="")
    writer = csv.DictWriter(buf, fieldnames=fieldnames)
    writer.writeheader()
    for e in entries:
        sqlite_info = e.get("sqlite") or {}
        ts_meta = e.get("timestamp_meta") or {}
        warns = list(e.get("warnings") or [])
        if e.get("corruption_reason"):
            warns.append(str(e["corruption_reason"]))
        writer.writerow({k: sanitize_csv_cell(v) for k, v in {
            "name": e.get("name", ""),
            "relative_path": e.get("relative_path", e.get("name", "")),
            "path": e.get("path", ""),
            "kind": e.get("kind", ""),
            "category": e.get("category", ""),
            "size_bytes": e.get("size", 0),
            "modified_timestamp": e.get("modified", 0),
            "modified_iso": e.get("modified_iso", ""),
            "reconstructed_date": ts_meta.get("reconstructed_date", ""),
            "timestamp_drift_detected": bool(ts_meta.get("timestamp_drift_detected", False)),
            "sha256": e.get("sha256", ""),
            "sha512": e.get("sha512", ""),
            "mime": e.get("mime", ""),
            "corrupt": bool(e.get("corrupt", False)),
            "orphaned": bool(e.get("orphaned", False)),
            "is_duplicate": e.get("sha256") in dup_hashes,
            "encrypted": bool(e.get("encrypted", False)),
            "sqlite_integrity": sqlite_info.get("integrity", ""),
            "warnings": "; ".join(warns),
        }.items()})
    write_private_file(target, buf.getvalue())
    return target


def write_media_recovery_report(
    report: dict[str, Any],
    output: Path | str,
    filename: str = "media-recovery-report.json",
) -> Path:
    """Generate a dedicated Media Recovery Report with category breakdowns, orphaned media, duplicates, and corrupt files."""
    out_dir = Path(output)
    ensure_private_dir(out_dir)
    media_entries = [e for e in report.get("entries", []) if e.get("kind") == "media"]
    corrupt_entries = [e for e in media_entries if e.get("corrupt")]

    payload = {
        "report_type": "media_recovery_report",
        "generated_at": _utc_now(),
        "source": report.get("source", ""),
        "total_media_files": len(media_entries),
        "total_media_bytes": sum(int(e.get("size", 0)) for e in media_entries),
        "corrupt_media_count": len(corrupt_entries),
        "orphaned_media_count": report.get("orphaned_media_count", 0),
        "category_counts": report.get("category_counts", {}),
        "duplicate_summary": {
            "duplicate_groups": report.get("duplicate_analysis", {}).get("group_count", 0),
            "duplicate_files": report.get("duplicate_analysis", {}).get("duplicate_file_count", 0),
            "wasted_bytes": report.get("duplicate_analysis", {}).get("wasted_bytes", 0),
        },
        "corrupt_files": [
            {
                "name": e.get("name"),
                "path": e.get("path"),
                "size": e.get("size"),
                "sha256": e.get("sha256"),
                "reason": e.get("corruption_reason"),
            }
            for e in corrupt_entries
        ],
        "media_inventory": [
            {
                "name": e.get("name"),
                "category": e.get("category"),
                "size": e.get("size"),
                "modified_iso": e.get("modified_iso"),
                "timestamp_meta": e.get("timestamp_meta", {}),
                "sha256": e.get("sha256"),
                "sha512": e.get("sha512", ""),
                "corrupt": bool(e.get("corrupt", False)),
                "orphaned": bool(e.get("orphaned", False)),
            }
            for e in media_entries
        ],
        "warnings": report.get("errors", []),
        "limitations": STANDARD_LIMITATIONS,
    }
    target = out_dir / filename
    write_private_file(target, json.dumps(payload, indent=2, ensure_ascii=False))
    return target


def write_database_health_report(
    report: dict[str, Any],
    output: Path | str,
    filename: str = "database-health-report.json",
) -> Path:
    """Generate a dedicated Database & Backup Health Report."""
    out_dir = Path(output)
    ensure_private_dir(out_dir)
    backup_health = report.get("backup_health", {})
    chat_dbs = report.get("chat_databases", [])

    payload = {
        "report_type": "database_health_report",
        "generated_at": _utc_now(),
        "source": report.get("source", ""),
        "health_status": backup_health.get("health_status", "Unknown"),
        "summary": {
            "total_backup_files": backup_health.get("total_backup_files", 0),
            "encrypted_crypt_count": backup_health.get("encrypted_crypt_count", 0),
            "format_breakdown": backup_health.get("format_breakdown", {}),
            "accessible_sqlite_count": backup_health.get("accessible_sqlite_count", 0),
            "healthy_sqlite_count": backup_health.get("healthy_sqlite_count", 0),
            "corrupt_sqlite_count": backup_health.get("corrupt_sqlite_count", 0),
            "suspicious_or_empty_count": backup_health.get("suspicious_or_empty_count", 0),
        },
        "databases": chat_dbs,
        "backups": backup_health.get("backups", []),
        "warnings": backup_health.get("warnings", []),
        "limitations": STANDARD_LIMITATIONS,
    }
    target = out_dir / filename
    write_private_file(target, json.dumps(payload, indent=2, ensure_ascii=False))
    return target


def write_backup_comparison_report(
    comparison: dict[str, Any],
    output: Path | str,
    filename: str = "backup-comparison-report.json",
) -> Path:
    """Write a structured Backup Comparison Report."""
    out_dir = Path(output)
    ensure_private_dir(out_dir)
    payload = {
        "report_type": "backup_comparison_report",
        "generated_at": _utc_now(),
        **comparison,
        "limitations": STANDARD_LIMITATIONS,
    }
    target = out_dir / filename
    write_private_file(target, json.dumps(payload, indent=2, ensure_ascii=False))
    return target


def write_verification_certificate(
    verification_result: dict[str, Any],
    output: Path | str,
    json_filename: str = "verification-certificate.json",
    pdf_filename: str = "verification-certificate.pdf",
) -> dict[str, Path]:
    """Write both JSON and printable PDF Recovery Verification Certificates."""
    out_dir = Path(output)
    ensure_private_dir(out_dir)

    cert_payload = {
        "report_type": "recovery_verification_certificate",
        "generated_at": _utc_now(),
        **verification_result,
        "limitations": [
            "This certificate attests that exported files matched their source SHA-256 and SHA-512 digests at copy time.",
            "Verification mode explicitly indicates whether an HMAC-SHA256 cryptographic signature or dual-checksum verification was used.",
            "Original source backup files were preserved without modification.",
        ],
    }
    json_target = out_dir / json_filename
    write_private_file(json_target, json.dumps(cert_payload, indent=2, ensure_ascii=False))

    pdf_target = out_dir / pdf_filename
    pdf = canvas.Canvas(str(pdf_target), pagesize=A4)
    _, height = A4
    y = height - 48
    pdf.setTitle("WhatsApp Recovery Engine v2.0 - Verification Certificate")

    header_lines = [
        "WHATSAPP RECOVERY ENGINE (v2.0) - RECOVERY VERIFICATION CERTIFICATE",
        f"Certificate ID: {verification_result.get('certificate_id', 'N/A')} | Session: {verification_result.get('session_id', 'N/A')}",
        f"Verification Mode: {verification_result.get('verification_mode', 'checksum_verified_only')}",
        f"Timestamp: {verification_result.get('timestamp', _utc_now())}",
        f"Source Root: {verification_result.get('source_root', '')}",
        f"Destination: {verification_result.get('destination', '')}",
        f"Files Requested: {verification_result.get('total_requested', 0)} | Verified OK: {verification_result.get('verified_count', 0)} | Failed: {verification_result.get('failed_count', 0)}",
        f"Manifest SHA-256: {verification_result.get('manifest_sha256', '')}",
        f"Manifest SHA-512: {str(verification_result.get('manifest_sha512', ''))[:64]}...",
        "-" * 95,
        "Verified File Checksums (Pre-Copy vs Post-Copy SHA-256 & SHA-512):",
    ]
    for line in header_lines:
        pdf.drawString(36, y, line[:115])
        y -= 15

    for item in verification_result.get("results", [])[:60]:
        status_label = "VERIFIED" if item.get("verified") else f"FAILED ({item.get('error', 'mismatch')})"
        name_str = Path(item.get("source", "")).name
        pdf.drawString(36, y, f"[{status_label}] {name_str} ({item.get('size', 0)} bytes)"[:115])
        y -= 13
        if item.get("source_sha256"):
            pdf.drawString(48, y, f"Pre-SHA256 : {item.get('source_sha256')}"[:115])
            y -= 12
            pdf.drawString(48, y, f"Post-SHA256: {item.get('destination_sha256')}"[:115])
            y -= 14
        if y < 60:
            pdf.showPage()
            y = height - 48

    pdf.save()
    os.chmod(pdf_target, 0o600)
    return {"json": json_target, "pdf": pdf_target}


def write_pdf(report: dict[str, Any], output: Path | str, filename: str = "recovery-report.pdf") -> Path:
    """Generate a comprehensive multi-section PDF forensic scan report."""
    out_dir = Path(output)
    ensure_private_dir(out_dir)
    target = out_dir / filename
    pdf = canvas.Canvas(str(target), pagesize=A4)
    _, height = A4
    y = height - 45
    pdf.setTitle("WhatsApp Recovery Engine v2.0 - Forensic Scan Report")

    est = report.get("recovery_estimate", {})
    bh = report.get("backup_health", {})
    cats = report.get("category_counts", {})

    lines = [
        "WHATSAPP RECOVERY ENGINE (v2.0) - FORENSIC SCAN & HEALTH REPORT",
        f"Generated At: {report.get('timestamp', _utc_now())}",
        f"Scanned Source: {report.get('source', '')}",
        f"Total Files Scanned: {report.get('files_scanned', 0)} | Media Files: {report.get('media_count', 0)} | Corrupt Media: {report.get('corrupt_media_count', 0)}",
        f"Backup Candidates: {report.get('backup_candidates', 0)} | Duplicate Groups: {len(report.get('duplicates', []))}",
        f"Recovery Readiness Assessment: {est.get('readiness', 'N/A')} (Qualitative assessment, never a guaranteed percentage)",
        f"Backup Health Status: {bh.get('health_status', 'N/A')} (Encrypted .crypt*: {bh.get('encrypted_crypt_count', 0)}, Accessible SQLite: {bh.get('accessible_sqlite_count', 0)})",
        "",
        "Media Breakdown by Category:",
        (
            f"  Photos: {cats.get('photos', 0)} | Videos: {cats.get('videos', 0)} | Voice Notes: {cats.get('voice_notes', 0)} | "
            f"Audio: {cats.get('audio', 0)} | Docs: {cats.get('documents', 0)} | Stickers: {cats.get('stickers', 0)} | "
            f"GIFs: {cats.get('gifs', 0)} | Thumbnails: {cats.get('thumbnails', 0)}"
        ),
        "",
        "Supporting Evidence:",
    ]
    for ev in est.get("evidence", [])[:5]:
        lines.append(f"  * {ev}")

    if bh.get("warnings") or report.get("errors"):
        lines.append("")
        lines.append("Warnings & Anomalies:")
        for w in (bh.get("warnings", []) + report.get("errors", []))[:6]:
            lines.append(f"  ! {w}")

    lines.extend([
        "",
        "Forensic Limitations & Disclaimers:",
        "  - Read-only local inventory: no unauthorized decryption of .crypt* files and no guarantee of deleted-data recovery.",
        "  - Deleted chats/media cannot be recovered unless present in an accessible database or backup snapshot.",
        "",
        "Scanned File Inventory (with SHA-256 Checksums):",
    ])

    for line in lines:
        pdf.drawString(36, y, str(line)[:112])
        y -= 14
        if y < 55:
            pdf.showPage()
            y = height - 45

    for entry in report.get("entries", [])[:60]:
        kind_or_cat = entry.get("category") or entry.get("kind", "file")
        sha_short = str(entry.get("sha256", ""))[:24]
        corrupt_tag = " [CORRUPT]" if entry.get("corrupt") else ""
        row_str = f"{kind_or_cat:<14} | {entry.get('name', ''):<28} | {entry.get('size', 0)} B | sha256:{sha_short}...{corrupt_tag}"
        pdf.drawString(36, y, row_str[:112])
        y -= 12
        if y < 55:
            pdf.showPage()
            y = height - 45

    pdf.save()
    os.chmod(target, 0o600)
    return target


def write_forensic_bundle(output: Path | str, filename: str = "forensic-evidence-bundle.zip") -> Path:
    """Package all generated reports in `output` into a single `.zip` bundle with `SHA256SUMS.txt` and `SHA512SUMS.txt`."""
    out_dir = Path(output)
    ensure_private_dir(out_dir)
    bundle_path = out_dir / filename

    report_artifacts = [
        "recovery-report.pdf",
        "recovery-scan.json",
        "file-inventory.csv",
        "media-recovery-report.json",
        "database-health-report.json",
        "backup-comparison-report.json",
        "verification-certificate.pdf",
        "verification-certificate.json",
    ]
    sha256_lines: list[str] = [
        f"# WhatsApp Recovery Engine (v2.0) - SHA-256 Manifest ({_utc_now()})"
    ]
    sha512_lines: list[str] = [
        f"# WhatsApp Recovery Engine (v2.0) - SHA-512 Manifest ({_utc_now()})"
    ]

    with zipfile.ZipFile(bundle_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for fname in report_artifacts:
            fpath = out_dir / fname
            if fpath.exists() and fpath.is_file():
                hashes = dual_checksum_file(fpath)
                sha256_lines.append(f"{hashes['sha256']}  {fname}")
                sha512_lines.append(f"{hashes['sha512']}  {fname}")
                zf.write(fpath, fname)
        zf.writestr("SHA256SUMS.txt", "\n".join(sha256_lines) + "\n")
        zf.writestr("SHA512SUMS.txt", "\n".join(sha512_lines) + "\n")

    os.chmod(bundle_path, 0o600)
    return bundle_path


def generate_all_scan_reports(report: dict[str, Any], output: Path | str) -> dict[str, str]:
    """Generate all core reports (JSON, PDF, CSV inventory, Media Recovery, DB Health, and Forensic Bundle) in one call."""
    out_dir = Path(output)
    paths = {
        "json": str(write_json(report, out_dir, "recovery-scan.json")),
        "pdf": str(write_pdf(report, out_dir, "recovery-report.pdf")),
        "csv": str(write_csv_inventory(report, out_dir, "file-inventory.csv")),
        "media": str(write_media_recovery_report(report, out_dir, "media-recovery-report.json")),
        "db_health": str(write_database_health_report(report, out_dir, "database-health-report.json")),
    }
    paths["bundle"] = str(write_forensic_bundle(out_dir))
    return paths


# ---------------------------------------------------------------------------
# v3.0 HTML Forensic Report Generator
# ---------------------------------------------------------------------------

import html as _html  # noqa: E402


def write_html_forensic_report(
    scan: dict[str, Any],
    output_path: Path,
    *,
    evidence_state: dict[str, Any] | None = None,
    comparison: dict[str, Any] | None = None,
) -> Path:
    """Write a self-contained, XSS-escaped HTML forensic analysis report (owner-only 0600)."""
    esc = _html.escape
    bh = scan.get("backup_health") or {}
    compat = bh.get("compatibility_report") or {}
    est = scan.get("recovery_estimate") or {}
    ai = scan.get("forensic_ai") or {}

    compat_rows = "".join(
        f"<tr><td>{esc(str(r.get('name', '')))}</td>"
        f"<td>{esc(str(r.get('format', '')))}</td>"
        f"<td>{int(r.get('size', 0)):,} B</td>"
        f"<td><strong>{esc(str(r.get('compatibility_status', '')))}</strong></td>"
        f"<td>{esc(str(r.get('note', '')))}</td></tr>"
        for r in compat.get("items", [])
    ) or "<tr><td colspan='5'>No backup files inspected.</td></tr>"

    verified_findings = "".join(
        f"<li><strong>{esc(str(f.get('type', '')))}:</strong> {esc(str(f.get('statement', '')))}</li>"
        for f in ai.get("verified_findings", [])
    ) or "<li>No verified findings recorded.</li>"

    inferred_obs = "".join(
        f"<li><strong>{esc(str(f.get('type', '')))}:</strong> {esc(str(f.get('statement', '')))}</li>"
        for f in ai.get("inferred_observations", [])
    ) or "<li>No inferred observations recorded.</li>"

    custody_rows = ""
    notes_rows = ""
    if evidence_state:
        custody_rows = "".join(
            f"<tr><td>{esc(str(c.get('timestamp', '')))}</td>"
            f"<td>{esc(str(c.get('evidence_id', '')))}</td>"
            f"<td>{esc(str(c.get('action', '')))}</td>"
            f"<td>{esc(str(c.get('operator', '')))}</td></tr>"
            for c in evidence_state.get("chain_of_custody", [])[:50]
        )
        notes_rows = "".join(
            f"<li>[{esc(str(n.get('timestamp', '')))}] <strong>{esc(str(n.get('operator', '')))}</strong> "
            f"({esc(str(n.get('category', '')))}): {esc(str(n.get('note', '')))}</li>"
            for n in evidence_state.get("investigator_notes", [])[:50]
        )

    cmp_section = ""
    if comparison and isinstance(comparison.get("summary"), dict):
        s = comparison["summary"]
        cmp_section = (
            "<section><h2>Before / After Snapshot Comparison</h2>"
            f"<p>Added: <strong>{s.get('added', 0)}</strong> | "
            f"Removed: <strong>{s.get('removed', 0)}</strong> | "
            f"Changed: <strong>{s.get('changed', 0)}</strong> | "
            f"Unchanged: <strong>{s.get('unchanged', 0)}</strong></p></section>"
        )

    doc = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>WhatsApp Recovery Engine v3.0 — Forensic Analysis Report</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background:#0f172a; color:#e2e8f0; margin:0; padding:2rem; line-height:1.5; }}
  .wrap {{ max-width:1040px; margin:0 auto; }}
  h1,h2 {{ color:#38bdf8; margin-top:1.5rem; }}
  .notice {{ background:#1e293b; border-left:4px solid #f59e0b; padding:0.9rem 1.1rem; border-radius:6px; margin:1rem 0; font-size:0.92rem; }}
  .kpi {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:0.8rem; margin:1rem 0; }}
  .card {{ background:#1e293b; padding:0.9rem; border-radius:8px; border:1px solid #334155; }}
  .card .val {{ font-size:1.4rem; font-weight:700; color:#f8fafc; }}
  table {{ width:100%; border-collapse:collapse; margin:0.75rem 0; font-size:0.9rem; }}
  th,td {{ border:1px solid #334155; padding:0.5rem 0.65rem; text-align:left; }}
  th {{ background:#1e293b; color:#93c5fd; }}
</style>
</head>
<body>
<div class="wrap">
  <h1>WhatsApp Recovery Engine v3.0 — Forensic Analysis Report</h1>
  <p>Generated: {esc(_utc_now())} | Source: <code>{esc(str(scan.get("source", "")))}</code></p>
  <div class="notice">
    <strong>Forensic Honesty &amp; Non-Certification Notice:</strong> This report summarizes read-only local inspection of user-owned backups.
    WhatsApp Recovery Engine is an offline analysis toolkit and is <strong>not</strong> independently court-certified forensic software.
    Verified findings are separated from inferred observations; permanently overwritten data cannot be recovered.
  </div>
  <div class="kpi">
    <div class="card"><div>Files Scanned</div><div class="val">{int(scan.get("files_scanned", 0))}</div></div>
    <div class="card"><div>Media Files</div><div class="val">{int(scan.get("media_count", 0))}</div></div>
    <div class="card"><div>Backup Candidates</div><div class="val">{int(scan.get("backup_candidates", 0))}</div></div>
    <div class="card"><div>Corrupt Media</div><div class="val">{int(scan.get("corrupt_media_count", 0))}</div></div>
    <div class="card"><div>Readiness</div><div class="val">{esc(str(est.get("readiness", "Unknown")))}</div></div>
  </div>
  <section>
    <h2>Backup Compatibility Matrix</h2>
    <table>
      <thead><tr><th>File</th><th>Format</th><th>Size</th><th>Validation Status</th><th>Detail</th></tr></thead>
      <tbody>{compat_rows}</tbody>
    </table>
  </section>
  {cmp_section}
  <section>
    <h2>Verified Findings (Direct Evidence)</h2>
    <ul>{verified_findings}</ul>
    <h2>Inferred Observations (Analytical — Not Guaranteed Recovery)</h2>
    <ul>{inferred_obs}</ul>
  </section>
  <section>
    <h2>Chain of Custody</h2>
    <table>
      <thead><tr><th>Timestamp</th><th>Evidence ID</th><th>Action</th><th>Operator</th></tr></thead>
      <tbody>{custody_rows or "<tr><td colspan='4'>No custody events recorded yet.</td></tr>"}</tbody>
    </table>
    <h2>Investigator Notes</h2>
    <ul>{notes_rows or "<li>No investigator notes recorded.</li>"}</ul>
  </section>
</div>
</body>
</html>
"""
    write_private_file(output_path, doc.encode("utf-8"), exclusive=False)
    return output_path
