"""Comprehensive v3.0.0 unit, integration, API, and security regression tests."""

from __future__ import annotations

import asyncio
import io
import json
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient

from wtk.adb import generate_device_compatibility_report, plan_resumable_transfer
from wtk.api import app
from wtk.backup_analyzer import (
    analyze_backup_chronology,
    generate_backup_compatibility_report,
    inspect_sqlite_shm,
    reconcile_message_ids,
)
from wtk.chat_analyzer import (
    analyze_deleted_candidates,
    generate_missing_records_report,
    reconstruct_conversation_history,
)
from wtk.cli import main as cli_main
from wtk.decryptor import create_synthetic_crypt_fixture, decrypt_backup_with_user_key
from wtk.evidence import EvidenceManager
from wtk.media_engine import batch_process_media, classify_corruption_detail, inspect_media_metadata
from wtk.reports import write_html_forensic_report
from wtk.sample_bootstrap import ensure_sample_data
from wtk.scanner import scan_tree
from wtk.security import (
    LocalSessionManager,
    decrypt_export_bundle,
    encrypt_export_bundle,
    safe_extract_zip,
)
from wtk.web_security import LocalGuardMiddleware, SlidingWindowRateLimiter


class TestV3BackupIntelligence(unittest.TestCase):
    def test_shm_sidecar_inspection_and_chronology_and_compatibility(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = ensure_sample_data(Path(td) / "samples")
            db_v2 = root / "snapshot_v2" / "Databases" / "msgstore.db"
            shm_path = Path(f"{db_v2}-shm")
            # Build a minimal valid 48-byte SQLite WAL-index (-shm) header
            hdr = bytearray(48)
            struct.pack_into("<I", hdr, 0, 3007000)  # iVersion
            hdr[12] = 1  # isInit
            struct.pack_into("<H", hdr, 14, 4096)  # szPage
            struct.pack_into("<I", hdr, 16, 12)  # mxFrame
            struct.pack_into("<I", hdr, 20, 5)  # nPage
            shm_path.write_bytes(bytes(hdr))

            shm = inspect_sqlite_shm(db_v2)
            self.assertTrue(shm["shm_present"])
            self.assertTrue(shm["valid_wal_index_header"])
            self.assertEqual(shm["page_size"], 4096)
            self.assertEqual(shm["max_frame"], 12)

            scan = scan_tree(root / "snapshot_v2")
            chrono = analyze_backup_chronology(scan["entries"])
            self.assertGreaterEqual(chrono["total_ordered_backups"], 5)
            compat = generate_backup_compatibility_report(scan["entries"])
            self.assertGreaterEqual(compat["summary"]["validated"], 2)
            self.assertGreaterEqual(compat["summary"]["header_only_needs_key"], 3)
            self.assertGreaterEqual(compat["summary"]["corrupt_or_empty"], 1)

    def test_message_id_reconciliation_detects_gaps(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = ensure_sample_data(Path(td) / "samples")
            db1 = root / "snapshot_v1" / "Databases" / "msgstore.db"
            db2 = root / "snapshot_v2" / "Databases" / "msgstore.db"
            rec = reconcile_message_ids([db1, db2])
            self.assertEqual(rec["databases_analyzed"], 2)
            # snapshot_v2 has IDs 1,3,4,5,6 (missing ID 2)
            v2_entry = [d for d in rec["per_database"] if d["database"] == str(db2)][0]
            self.assertEqual(v2_entry["missing_id_total"], 1)
            self.assertEqual(v2_entry["missing_id_ranges"][0]["from_id"], 2)

    def test_crypt_wrong_key_and_truncated_backups_fail_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            root = ensure_sample_data(tmp / "samples")
            plain_db = root / "snapshot_v2" / "Databases" / "msgstore.db"
            good_key = "11" * 32
            wrong_key = "22" * 32
            for fmt in ("crypt12", "crypt14", "crypt15"):
                enc_path = tmp / f"test.{fmt}"
                create_synthetic_crypt_fixture(fmt, plain_db.read_bytes(), bytes.fromhex(good_key), enc_path)
                with self.assertRaises(Exception):
                    decrypt_backup_with_user_key(enc_path, wrong_key, tmp / f"out_{fmt}.db", allow_path=False)
                trunc = tmp / f"trunc.{fmt}"
                trunc.write_bytes(enc_path.read_bytes()[:20])
                with self.assertRaises(Exception):
                    decrypt_backup_with_user_key(trunc, good_key, tmp / f"out_trunc_{fmt}.db", allow_path=False)


class TestV3ChatAndMediaAndForensics(unittest.TestCase):
    def test_multi_backup_reconstruction_deleted_candidates_and_missing_report(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = ensure_sample_data(Path(td) / "samples")
            db1 = root / "snapshot_v1" / "Databases" / "msgstore.db"
            db2 = root / "snapshot_v2" / "Databases" / "msgstore.db"

            recon = reconstruct_conversation_history([db1, db2])
            self.assertEqual(recon["valid_databases"], 2)
            # ID 2 was in snapshot_v1 and deleted in snapshot_v2 -> reconstructed_from_older_backup
            self.assertGreaterEqual(recon["summary"]["reconstructed_from_older_backup"], 1)
            self.assertGreaterEqual(recon["summary"]["modified_across_backups"], 1)

            deleted = analyze_deleted_candidates(db2, older_db_paths=[db1])
            self.assertTrue(deleted["ok"])
            self.assertEqual(deleted["id_gap_missing_count"], 1)
            self.assertEqual(deleted["recoverable_from_older_count"], 1)

            scan = scan_tree(root / "snapshot_v2")
            missing = generate_missing_records_report([db1, db2], media_entries=scan["entries"])
            self.assertEqual(missing["id_gap_missing_count"], 1)
            self.assertGreaterEqual(missing["missing_attachment_count"], 0)

    def test_media_corruption_taxonomy_metadata_and_pagination(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = ensure_sample_data(Path(td) / "samples")
            scan = scan_tree(root / "snapshot_v2")
            batch = batch_process_media(scan["entries"], page=1, page_size=4, max_file_bytes=40)
            self.assertEqual(batch["page"], 1)
            self.assertEqual(len(batch["items"]), 4)
            self.assertGreaterEqual(batch["total_pages"], 2)
            self.assertIn("signature_mismatch", batch["corruption_taxonomy"])
            self.assertGreater(batch["oversized_count"], 0)

            corrupt_jpg = root / "snapshot_v2" / "Media" / "WhatsApp Images" / "IMG-20261015-CORRUPT.jpg"
            meta = inspect_media_metadata(corrupt_jpg)
            self.assertEqual(meta["corruption_class"], "signature_mismatch")
            zero_cls = classify_corruption_detail({"name": "a.jpg", "size": 0, "corrupt": True})
            self.assertEqual(zero_cls["corruption_class"], "empty_zero_bytes")

    def test_evidence_notes_acquisition_search_and_html_report(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            root = ensure_sample_data(tmp / "samples")
            scan = scan_tree(root / "snapshot_v2")
            mgr = EvidenceManager()
            ev = mgr.register_evidence(
                root / "snapshot_v2" / "Databases" / "msgstore.db",
                source_provenance="android_adb_pull",
            )
            note = mgr.add_investigator_note(
                "Observed <script>alert(1)</script> gap on ID 2",
                operator="analyst-1",
                evidence_id=ev["evidence_id"],
            )
            acq = mgr.record_acquisition_log(
                str(root / "snapshot_v2"),
                method="adb_authorized_pull",
                operator="analyst-1",
                device_serial="RF8M123456",
            )
            self.assertTrue(note["note_id"].startswith("NOTE-"))
            self.assertTrue(acq["acquisition_id"].startswith("ACQ-"))
            found = mgr.search_events(query="analyst-1")
            self.assertGreaterEqual(len(found), 2)

            html_path = write_html_forensic_report(
                scan,
                tmp / "forensic-report.html",
                evidence_state=mgr.list_state(),
            )
            html_text = html_path.read_text(encoding="utf-8")
            self.assertIn("not</strong> independently court-certified", html_text)
            self.assertNotIn("<script>alert(1)</script>", html_text)
            self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_text)

    def test_adb_compatibility_and_resumable_transfer_planner(self) -> None:
        fake_dev = {
            "adb_installed": True,
            "devices": [
                {"serial": "EMU12345", "model": "Pixel", "android_version": "14", "api_level": "34", "state": "device", "whatsapp_folders": []},
                {"serial": "LOCKED99", "model": "Phone", "android_version": "13", "api_level": "33", "state": "unauthorized", "whatsapp_folders": []},
            ],
        }
        compat = generate_device_compatibility_report(fake_dev)
        self.assertEqual(compat["device_count"], 2)
        self.assertEqual(compat["devices"][0]["readiness"], "authorized_scoped_storage_active")
        self.assertEqual(compat["devices"][1]["readiness"], "blocked_unauthorized_or_offline")

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            root = ensure_sample_data(tmp / "samples")
            scan = scan_tree(root / "snapshot_v1")
            dst = tmp / "partial_pull"
            dst.mkdir()
            # Copy one file intact and one file truncated
            first = scan["entries"][0]
            rel0 = Path(first["relative_path"])
            (dst / rel0).parent.mkdir(parents=True, exist_ok=True)
            (dst / rel0).write_bytes(Path(first["path"]).read_bytes())

            second = scan["entries"][1]
            rel1 = Path(second["relative_path"])
            (dst / rel1).parent.mkdir(parents=True, exist_ok=True)
            (dst / rel1).write_bytes(b"trunc")

            plan = plan_resumable_transfer(scan["entries"], dst)
            self.assertFalse(plan["transfer_complete"])
            self.assertEqual(plan["already_verified_count"], 1)
            self.assertEqual(plan["partial_or_corrupted_count"], 1)
            self.assertEqual(plan["missing_count"], len(scan["entries"]) - 2)


class TestV3SecurityAndApi(unittest.TestCase):
    def test_safe_extract_zip_blocks_zip_slip_and_zip_bomb(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            slip_zip = tmp / "slip.zip"
            with zipfile.ZipFile(slip_zip, "w") as zf:
                zf.writestr("../../evil.txt", b"pwned")
            with self.assertRaises(ValueError):
                safe_extract_zip(slip_zip, tmp / "out1")

            bomb_zip = tmp / "bomb.zip"
            with zipfile.ZipFile(bomb_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("zeros.bin", b"\x00" * (2 * 1024 * 1024))
            with self.assertRaises(ValueError):
                safe_extract_zip(bomb_zip, tmp / "out2", max_ratio=20.0)

            good_zip = tmp / "good.zip"
            with zipfile.ZipFile(good_zip, "w") as zf:
                zf.writestr("folder/hello.txt", b"forensic-ok")
            res = safe_extract_zip(good_zip, tmp / "out3")
            self.assertEqual(res["extracted_count"], 1)

    def test_encrypted_export_bundle_roundtrip_and_tamper_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            plain = tmp / "bundle.zip"
            plain.write_bytes(b"PK\x03\x04test-forensic-bundle-payload")
            enc = tmp / "bundle.zip.wre3enc"
            dec = tmp / "bundle_dec.zip"

            with self.assertRaises(ValueError):
                encrypt_export_bundle(plain, enc, "short")

            meta = encrypt_export_bundle(plain, enc, "StrongForensicPassphrase2026!")
            self.assertEqual(meta["cipher"], "AES-256-GCM")
            res = decrypt_export_bundle(enc, dec, "StrongForensicPassphrase2026!")
            self.assertEqual(dec.read_bytes(), plain.read_bytes())
            self.assertEqual(res["plaintext_sha256"], meta["plaintext_sha256"])

            # Tamper last byte -> AES-GCM tag failure
            tampered = bytearray(enc.read_bytes())
            tampered[-1] ^= 0xFF
            enc.write_bytes(bytes(tampered))
            with self.assertRaises(Exception):
                decrypt_export_bundle(enc, tmp / "tampered.zip", "StrongForensicPassphrase2026!")

    def test_rate_limiter_returns_429_with_retry_after(self) -> None:
        limiter = SlidingWindowRateLimiter(max_requests=2, window_seconds=60.0)
        self.assertEqual(limiter.allow("127.0.0.1")[0], True)
        self.assertEqual(limiter.allow("127.0.0.1")[0], True)
        allowed, retry = limiter.allow("127.0.0.1")
        self.assertFalse(allowed)
        self.assertGreaterEqual(retry, 1)

        async def dummy_app(scope, receive, send):
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"{}"})

        mw = LocalGuardMiddleware(
            dummy_app,
            allowed_hosts=["127.0.0.1"],
            session_manager=LocalSessionManager(),
            rate_limit_per_minute=1,
        )

        async def _call():
            statuses = []
            for _ in range(2):
                sent = []

                async def send(msg):
                    sent.append(msg)

                await mw(
                    {"type": "http", "method": "GET", "path": "/api/status", "headers": [(b"host", b"127.0.0.1")], "client": ("127.0.0.1", 1234)},
                    lambda: None,
                    send,
                )
                statuses.append(sent[0]["status"])
            return statuses

        self.assertEqual(asyncio.run(_call()), [200, 429])

    def test_v3_api_endpoints_and_ui_wiring(self) -> None:
        client = TestClient(app, base_url="http://127.0.0.1:8000")
        st = client.get("/api/status").json()
        self.assertEqual(st["version"], "3.0.0")
        sample_dir = st["sample_data_path"]

        # Scan snapshot_v2 first
        r_scan = client.post("/api/scan", json={"source": f"{sample_dir}/snapshot_v2"})
        self.assertEqual(r_scan.status_code, 200)

        # Chronology & compatibility
        r_ch = client.get("/api/backup/chronology")
        self.assertEqual(r_ch.status_code, 200)
        self.assertIn("compatibility_report", r_ch.json())

        # Reconstruct & deleted candidates & missing report
        dbs = [f"{sample_dir}/snapshot_v1/Databases/msgstore.db", f"{sample_dir}/snapshot_v2/Databases/msgstore.db"]
        self.assertEqual(client.post("/api/backup/reconcile-ids", json={"db_paths": dbs}).status_code, 200)
        r_bi = client.post("/api/backups/analyze", json={"paths": dbs})
        self.assertEqual(r_bi.status_code, 200)
        self.assertEqual(r_bi.json()["overall_status"], "all_validated")
        r_rec = client.post("/api/chat/reconstruct", json={"db_paths": dbs})
        self.assertEqual(r_rec.status_code, 200)
        self.assertGreaterEqual(r_rec.json()["summary"]["reconstructed_from_older_backup"], 1)

        self.assertEqual(
            client.post("/api/chat/deleted-candidates", json={"latest_db_path": dbs[1], "older_db_paths": [dbs[0]]}).status_code,
            200,
        )
        self.assertEqual(client.post("/api/chat/missing-report", json={"db_paths": dbs}).status_code, 200)

        # Media batch & ADB compat & Evidence notes/events & HTML report
        self.assertEqual(client.post("/api/media/batch", json={"page": 1, "page_size": 10}).status_code, 200)
        self.assertEqual(client.get("/api/adb/compatibility").status_code, 200)
        self.assertEqual(client.post("/api/evidence/notes", json={"note": "v3 verification note"}).status_code, 200)
        self.assertEqual(client.get("/api/evidence/events?q=verification").status_code, 200)
        r_html = client.get("/api/report/html")
        self.assertEqual(r_html.status_code, 200)
        self.assertIn("Forensic Analysis Report", r_html.text)

        # Encrypt bundle
        r_enc = client.post("/api/export/encrypt", json={"passphrase": "ValidPassphrase2026!"})
        self.assertEqual(r_enc.status_code, 200)

        # UI contains v3.0 controls
        dash = client.get("/").text
        for ctrl in ("WRE v3.0", "v3LoadChronologyBtn", "v3ReconstructChatsBtn", "v3AddNoteBtn", "v3ConfirmModal"):
            self.assertIn(ctrl, dash)

    def test_v3_cli_commands(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = ensure_sample_data(Path(td) / "samples")
            db1 = str(root / "snapshot_v1" / "Databases" / "msgstore.db")
            db2 = str(root / "snapshot_v2" / "Databases" / "msgstore.db")
            self.assertEqual(cli_main(["reconstruct-chats", db1, db2]), 0)
            self.assertEqual(cli_main(["reconcile-ids", db1, db2]), 0)
            self.assertEqual(cli_main(["device-compat"]), 0)


if __name__ == "__main__":
    unittest.main()
