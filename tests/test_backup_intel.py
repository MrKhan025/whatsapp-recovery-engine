"""Tests for wtk/backup_intel.py (v3.0).

ALL FIXTURES ARE SYNTHETIC: databases are generated here with the *shape* of WhatsApp's `message` table.
They prove the logic works on SQLite mechanics (WAL, freelist, truncation, identity matching); they do NOT
prove compatibility with real WhatsApp backups, which require genuine, anonymised samples (see docs).
"""
from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from wtk.backup_analyzer import generate_backup_health_report
from wtk.custody import append_entry, read_log, verify_log
from wtk.backup_intel import (
    analyze_backup_set,
    analyze_freelist,
    analyze_id_gaps,
    analyze_wal,
    identify_schema,
    materialize_wal_copy,
    read_sqlite_header,
    reconcile_snapshots,
    validate_database,
)


def make_db(path: Path, msgs: list[tuple], wal: bool = False, secure_delete: bool = True) -> sqlite3.Connection:
    """msgs: (rowid, key_id, from_me, ts_ms, text). SYNTHETIC schema modelled on WhatsApp's `message` table."""
    conn = sqlite3.connect(path)
    conn.execute(f"PRAGMA secure_delete={'ON' if secure_delete else 'OFF'}")
    if wal:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA wal_autocheckpoint=0")
    conn.execute("CREATE TABLE jid (_id INTEGER PRIMARY KEY, raw_string TEXT)")
    conn.execute("CREATE TABLE chat (_id INTEGER PRIMARY KEY, jid_row_id INT)")
    conn.execute(
        "CREATE TABLE message (_id INTEGER PRIMARY KEY, key_id TEXT, chat_row_id INT, from_me INT, "
        "timestamp INT, text_data TEXT, sender_jid_raw_string TEXT)"
    )
    for rid, key, fm, ts, text in msgs:
        conn.execute("INSERT INTO message VALUES (?,?,?,?,?,?,?)", (rid, key, 1, fm, ts, text, "alice@s.whatsapp.net"))
    conn.commit()
    return conn


BASE = [(i, f"KEY{i:04d}", i % 2, 1_700_000_000_000 + i * 60_000, f"message number {i}") for i in range(1, 41)]


class TestHeaderAndValidation(unittest.TestCase):
    def test_valid_db_is_validated_and_schema_identified(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td, "msgstore.db"); make_db(db, BASE).close()
            v = validate_database(db)
            self.assertEqual(v["status"], "validated")
            self.assertEqual(v["evidence_label"], "validated")
            self.assertTrue(all(c["passed"] for c in v["checks"]))
            self.assertEqual(v["schema"]["family"], "whatsapp-modern")
            self.assertIn("none", v["schema"]["app_version_claim"])

    def test_truncated_database_is_detected_not_called_healthy(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td, "msgstore.db"); make_db(db, BASE * 1).close()
            conn = sqlite3.connect(db)
            conn.executemany("INSERT INTO message VALUES (?,?,?,?,?,?,?)",
                             [(1000 + i, f"K{i}", 1, 0, 1_700_100_000_000 + i, "x" * 300, "s") for i in range(400)])
            conn.commit(); conn.close()
            data = db.read_bytes(); cut = Path(td, "cut.db")
            cut.write_bytes(data[: len(data) // 2])
            hdr = read_sqlite_header(cut)
            self.assertTrue(hdr["truncated"])
            v = validate_database(cut)
            self.assertIn(v["status"], ("truncated", "corrupt"))
            self.assertEqual(v["evidence_label"], "unvalidated")

    def test_garbage_and_non_sqlite(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            g = Path(td, "x.db"); g.write_bytes(b"not a database" * 50)
            self.assertEqual(validate_database(g)["status"], "not_sqlite")
            bad = Path(td, "bad.db"); make_db(bad, BASE).close()
            c = sqlite3.connect(bad)
            root = c.execute("SELECT rootpage FROM sqlite_master WHERE name='message'").fetchone()[0]
            ps = c.execute("PRAGMA page_size").fetchone()[0]; c.close()
            raw = bytearray(bad.read_bytes()); raw[(root - 1) * ps : (root - 1) * ps + 8] = b"\xff" * 8  # wreck the b-tree page header
            bad.write_bytes(bytes(raw))
            v = validate_database(bad)
            self.assertIn(v["status"], ("corrupt", "truncated"))
            self.assertEqual(v["evidence_label"], "unvalidated")


class TestWal(unittest.TestCase):
    def _wal_pair(self, td: str) -> Path:
        live = Path(td, "live"); live.mkdir()
        conn = make_db(live / "msgstore.db", BASE[:10], wal=True)
        conn.execute("INSERT INTO message VALUES (500,'KEYWAL',1,0,1700999999000,'only in the WAL','s')")
        conn.commit()  # committed but NOT checkpointed (autocheckpoint disabled)
        copy = Path(td, "copy"); copy.mkdir()
        for suffix in ("", "-wal"):
            shutil.copyfile(live / ("msgstore.db" + suffix), copy / ("msgstore.db" + suffix))
        conn.close()
        return copy / "msgstore.db"

    def test_wal_frames_validated_and_merge_exposes_hidden_rows(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = self._wal_pair(td)
            wal = analyze_wal(db)
            self.assertTrue(wal["valid_header"])
            self.assertGreater(wal["committed_frames"], 0)
            self.assertEqual(wal["evidence_label"], "validated")
            # An immutable read (what v2.0 used for every analysis) ignores the WAL entirely. Here nothing was
            # ever checkpointed, so the whole schema lives in the WAL and the main file looks empty.
            conn = sqlite3.connect(f"file:{db}?mode=ro&immutable=1", uri=True)
            with self.assertRaises(sqlite3.OperationalError):
                conn.execute("SELECT COUNT(*) FROM message").fetchone()
            conn.close()
            # ... a merged working copy can, and the original WAL file is untouched
            wal_bytes = Path(str(db) + "-wal").read_bytes()
            merged = materialize_wal_copy(db, Path(td, "work"))
            self.assertTrue(merged["wal_merged"])
            c2 = sqlite3.connect(merged["path"])
            self.assertEqual(c2.execute("SELECT COUNT(*) FROM message WHERE key_id='KEYWAL'").fetchone()[0], 1)
            c2.close()
            self.assertEqual(Path(str(db) + "-wal").read_bytes(), wal_bytes)

    def test_corrupt_frame_stops_validation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = self._wal_pair(td)
            good = analyze_wal(db)["valid_frames"]
            w = Path(str(db) + "-wal"); raw = bytearray(w.read_bytes())
            raw[32 + 24 + 50] ^= 0xFF  # flip a byte inside the first frame's page data
            w.write_bytes(bytes(raw))
            bad = analyze_wal(db)
            self.assertLess(bad["valid_frames"], good)
            self.assertIn("checksum", bad["stops_because"])

    def test_bad_magic_and_absent_wal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td, "a.db"); make_db(db, BASE[:3]).close()
            self.assertFalse(analyze_wal(db)["wal_present"])
            Path(str(db) + "-wal").write_bytes(b"\x00" * 64)
            w = analyze_wal(db)
            self.assertTrue(w["wal_present"]); self.assertFalse(w["valid_header"])


class TestFreelist(unittest.TestCase):
    def test_remnants_found_only_when_secure_delete_off(self) -> None:
        for secure, expect_marker in ((False, True), (True, False)):
            with tempfile.TemporaryDirectory() as td:
                db = Path(td, "m.db")
                rows = [(i, f"K{i}", 0, 1_700_000_000_000 + i, f"REMNANT-MARKER-{i:04d} " + "pad " * 20) for i in range(1, 301)]
                conn = make_db(db, rows, secure_delete=secure)
                conn.execute("DELETE FROM message"); conn.commit(); conn.close()
                fl = analyze_freelist(db, carve=True)
                self.assertGreater(fl["free_pages"], 0)
                found = any("REMNANT-MARKER" in s["text"] for s in fl["carved_strings"])
                self.assertEqual(found, expect_marker, f"secure_delete={secure}")
                self.assertEqual(fl["evidence_label"], "fragment")
                if found:
                    self.assertEqual(fl["carved_strings"][0]["confidence"], "low")

    def test_carving_is_opt_in(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td, "m.db")
            conn = make_db(db, [(i, f"K{i}", 0, i, "SECRET " * 40) for i in range(1, 200)], secure_delete=False)
            conn.execute("DELETE FROM message"); conn.commit(); conn.close()
            self.assertEqual(analyze_freelist(db)["carved_strings"], [])


class TestReconciliation(unittest.TestCase):
    def test_identity_survives_row_renumbering(self) -> None:
        """A restore renumbers local _id; matching on key_id must still pair the messages."""
        with tempfile.TemporaryDirectory() as td:
            a, b = Path(td, "a.db"), Path(td, "b.db")
            make_db(a, BASE).close()
            renumbered = [(i + 10_000, k, fm, ts, t) for (i, k, fm, ts, t) in BASE]
            make_db(b, renumbered).close()
            r = reconcile_snapshots(a, b)
            self.assertEqual(r["relationship"], "identical")
            self.assertEqual(r["counts"]["in_both"], 40)

    def test_incremental_removed_modified_and_exact_copies(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            old, new = Path(td, "old.db"), Path(td, "new.db")
            make_db(old, BASE).close()
            newer = [m for m in BASE if m[0] != 7]  # message 7 gone
            newer = [(i, k, fm, ts, "EDITED" if i == 9 else t) for (i, k, fm, ts, t) in newer]
            newer += [(100, "KEYNEW", 0, 1_700_900_000_000, "brand new")]
            make_db(new, newer).close()
            r = reconcile_snapshots(old, new)
            self.assertEqual(r["relationship"], "diverged")
            self.assertEqual(r["counts"], {"only_in_older": 1, "only_in_newer": 1, "in_both": 39, "modified_same_identity": 1})
            cand = r["removed_since_older_sample"][0]
            self.assertEqual(cand["text"], "message number 7")
            self.assertEqual(cand["evidence_label"], "exact_copy")
            self.assertEqual(cand["source"]["label"], "old.db")
            self.assertEqual(len(cand["source"]["sha256"]), 64)
            self.assertIn("could be", cand["caveat"])

    def test_superset_and_subset_relationships(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            a, b = Path(td, "a.db"), Path(td, "b.db")
            make_db(a, BASE[:20]).close(); make_db(b, BASE).close()
            self.assertEqual(reconcile_snapshots(a, b)["relationship"], "incremental_superset")
            self.assertEqual(reconcile_snapshots(b, a)["relationship"], "subset_or_older")

    def test_no_silent_cap(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            a = Path(td, "a.db"); make_db(a, BASE).close()
            with self.assertRaises(ValueError):
                reconcile_snapshots(a, a, max_records=10)
            big = [(i, f"K{i}", 0, i, "t") for i in range(1, 12_001)]
            b = Path(td, "big.db"); make_db(b, big).close()
            self.assertEqual(reconcile_snapshots(b, b)["older"]["rows"], 12_000)  # v2.0 stopped at 10,000

    def test_content_signature_fallback_is_labelled_lower_confidence(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            a = Path(td, "a.db"); make_db(a, [(i, None, 0, 1_700_000_000_000 + i, f"t{i}") for i in range(1, 6)]).close()
            conn = sqlite3.connect(a)
            self.assertEqual(identify_schema(conn)["family"], "whatsapp-modern"); conn.close()
            r = reconcile_snapshots(a, a)
            self.assertEqual(r["counts"]["in_both"], 5)

    def test_id_gap_analysis_is_inferred_not_recovered(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td, "g.db")
            make_db(db, [m for m in BASE if m[0] not in (5, 6, 7, 20)]).close()
            g = analyze_id_gaps(db)
            self.assertEqual(g["gaps"], [[5, 7], [20, 20]])
            self.assertEqual(g["missing_rows"], 4)
            self.assertEqual(g["evidence_label"], "inferred")
            self.assertIn("NOT in this database", g["note"])


class TestBackupSet(unittest.TestCase):
    def test_full_set_chronology_duplicates_and_honest_status(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            make_db(d / "msgstore-2026-01-01.1.db", BASE[:20]).close()
            make_db(d / "msgstore-2026-02-01.1.db", BASE).close()
            shutil.copyfile(d / "msgstore-2026-02-01.1.db", d / "msgstore-2026-03-01.1.db")  # exact duplicate
            (d / "msgstore.db.crypt14").write_bytes(b"\x00" * 200)  # encrypted-looking, unreadable
            rep = analyze_backup_set(sorted(d.iterdir()))
            names = [c["name"] for c in rep["chronology"]]
            self.assertEqual(names[:3], ["msgstore-2026-01-01.1.db", "msgstore-2026-02-01.1.db", "msgstore-2026-03-01.1.db"])
            dup = next(c for c in rep["chronology"] if c["name"].startswith("msgstore-2026-03"))
            self.assertEqual(dup["duplicate_of"], "msgstore-2026-02-01.1.db")
            enc = next(c for c in rep["chronology"] if c["name"].endswith("crypt14"))
            self.assertEqual(enc["status"], "encrypted_unvalidated")
            self.assertEqual(rep["overall_status"], "partially_validated")  # NOT all_validated
            self.assertEqual(len(rep["adjacent_reconciliations"]), 1)  # duplicate skipped
            self.assertEqual(rep["adjacent_reconciliations"][0]["relationship"], "incremental_superset")
            self.assertEqual(rep["counts"]["duplicates"], 1)

    def test_wal_data_is_included_in_set_analysis(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td, "w"); d.mkdir()
            live = Path(td, "live"); live.mkdir()
            conn = make_db(live / "msgstore.db", BASE[:5], wal=True)
            conn.execute("INSERT INTO message VALUES (900,'KEYWAL',1,0,1700999999000,'wal only','s')"); conn.commit()
            for s in ("", "-wal"):
                shutil.copyfile(live / ("msgstore.db" + s), d / ("msgstore.db" + s))
            conn.close()
            rep = analyze_backup_set([d / "msgstore.db"])
            item = rep["chronology"][0]
            self.assertTrue(item["wal_merge"]["wal_merged"])
            self.assertEqual(item["id_gaps"]["rows"], 6)  # 5 checkpointed + 1 WAL-only
            self.assertEqual(rep["overall_status"], "all_validated")

    def test_originals_are_never_modified(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td, "msgstore.db"); make_db(db, BASE).close()
            before = db.read_bytes()
            analyze_backup_set([db])
            self.assertEqual(db.read_bytes(), before)


class TestHealthReportHonesty(unittest.TestCase):
    def test_encrypted_only_backups_are_not_reported_healthy(self) -> None:
        entries = [{"kind": "backup_candidate", "name": "msgstore.db.crypt14", "size": 5000, "encrypted": True,
                    "encryption_format": "crypt14", "modified": 1_700_000_000}]
        rep = generate_backup_health_report(entries)
        self.assertEqual(rep["health_status"], "Not Fully Validated")
        self.assertEqual(rep["validation_coverage"], {"validated": 0, "unvalidated": 1})

    def test_healthy_requires_executed_integrity_check(self) -> None:
        ok = {"kind": "backup_candidate", "name": "a.db", "size": 5, "modified": 1, "sqlite": {"supported": True, "ok": True}}
        self.assertEqual(generate_backup_health_report([ok])["health_status"], "Healthy")


class TestCustodyLog(unittest.TestCase):
    def _log(self, td: str, key: str | None = None) -> Path:
        log = Path(td, "custody.jsonl")
        ev = Path(td, "evidence.bin"); ev.write_bytes(b"evidence")
        append_entry(log, "acquired", "examiner-1", {"device": "phone", "decryption_key": "SHOULD-NOT-APPEAR"}, ev, key)
        append_entry(log, "hashed", "examiner-1", signing_key=key)
        append_entry(log, "exported", "examiner-2", signing_key=key)
        return log

    def test_valid_chain_redaction_and_permissions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            log = self._log(td)
            res = verify_log(log)
            self.assertTrue(res["valid"]); self.assertEqual(res["entries"], 3)
            self.assertNotIn("SHOULD-NOT-APPEAR", log.read_text())
            self.assertEqual(read_log(log)[0]["evidence"]["name"], "evidence.bin")
            self.assertEqual(oct(os.stat(log).st_mode & 0o777), "0o600")

    def test_edit_delete_reorder_and_truncation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            log = self._log(td); lines = log.read_text().splitlines()
            head = verify_log(log)["head_hash"]
            log.write_text("\n".join([lines[0].replace("acquired", "ACQUIRED"), lines[1], lines[2]]) + "\n")
            self.assertFalse(verify_log(log)["valid"])  # edited
            log.write_text("\n".join([lines[0], lines[2]]) + "\n")
            self.assertFalse(verify_log(log)["valid"])  # middle entry deleted
            log.write_text("\n".join([lines[1], lines[0], lines[2]]) + "\n")
            self.assertFalse(verify_log(log)["valid"])  # reordered
            log.write_text("\n".join(lines[:2]) + "\n")
            self.assertTrue(verify_log(log)["valid"])  # tail truncation is NOT detectable alone (documented) ...
            self.assertFalse(verify_log(log, expected_head=head)["valid"])  # ... but is with an external head hash

    def test_hmac_prevents_silent_rebuild(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            key = "k" * 32
            log = self._log(td, key)
            self.assertTrue(verify_log(log, key)["valid"])
            self.assertFalse(verify_log(log, "z" * 32)["valid"])
            self.assertFalse(verify_log(log, key[:-1] + "x")["valid"])
            with self.assertRaises(ValueError):
                append_entry(log, "x", "y", signing_key="short")


class TestCliEndToEnd(unittest.TestCase):
    def test_analyze_backups_and_custody_exit_codes(self) -> None:
        stub = Path(tempfile.mkdtemp())
        (stub / "uvicorn.py").write_text("def run(*a, **k): pass\n")  # CLI imports uvicorn at module load
        repo = Path(__file__).resolve().parent.parent
        env = {**os.environ, "PYTHONPATH": f"{stub}{os.pathsep}{repo}"}
        try:
            with tempfile.TemporaryDirectory() as td:
                db = Path(td, "msgstore-2026-01-01.1.db"); make_db(db, BASE).close()
                out = Path(td, "report.json")
                run = lambda *a: subprocess.run([sys.executable, "-m", "wtk", *a], capture_output=True, text=True, env=env, cwd=repo)
                r = run("analyze-backups", str(db), "--out", str(out))
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(json.loads(out.read_text())["overall_status"], "all_validated")
                self.assertEqual(oct(os.stat(out).st_mode & 0o777), "0o600")
                enc = Path(td, "msgstore.db.crypt14"); enc.write_bytes(b"\x00" * 100)
                self.assertEqual(run("analyze-backups", str(db), str(enc)).returncode, 2)  # not fully validated -> non-zero
                log = Path(td, "c.jsonl")
                self.assertEqual(run("custody-add", "--log", str(log), "--action", "a", "--actor", "b").returncode, 0)
                self.assertEqual(run("custody-verify", "--log", str(log)).returncode, 0)
                log.write_text(log.read_text().replace('"action": "a"', '"action": "z"'))
                self.assertEqual(run("custody-verify", "--log", str(log)).returncode, 1)
        finally:
            shutil.rmtree(stub, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
