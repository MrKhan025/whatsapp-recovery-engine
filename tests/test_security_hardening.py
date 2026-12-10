"""Regression tests for the v2.1 security hardening (one or more tests per audited finding).

Pure-Python on purpose: nothing here needs FastAPI, so these run in any environment.
"""
from __future__ import annotations

import asyncio
import csv
import io
import json
import os
import sqlite3
import stat
import tempfile
import time
import unittest
import zlib
from pathlib import Path

from wtk import depcheck
from wtk.chat_analyzer import export_chat_records
from wtk.decryptor import create_synthetic_crypt_fixture, decrypt_backup_with_user_key, parse_user_key
from wtk.media_engine import generate_media_thumbnail, preview_disposition
from wtk.reports import write_csv_inventory
from wtk.security import (
    EncryptedTempStore,
    LocalSessionManager,
    bounded_zlib_decompress,
    is_allowed_host,
    is_same_origin,
    normalize_host,
    parse_allowed_hosts,
    sanitize_csv_cell,
    validate_bind_host,
    validate_export_destination,
    write_private_file,
)
from wtk.verification import verified_export, verify_certificate
from wtk.web_security import LocalGuardMiddleware


def _make_db(path: Path) -> bytes:
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE messages (_id INTEGER PRIMARY KEY, data TEXT)")
    conn.execute("INSERT INTO messages (data) VALUES ('hello')")
    conn.commit()
    conn.close()
    return path.read_bytes()


class TestSessionManagerHardening(unittest.TestCase):
    def test_csrf_fails_closed_when_missing(self) -> None:
        mgr = LocalSessionManager()
        s = mgr.create_session()
        self.assertFalse(mgr.verify_request(s["token"], None, require_csrf=True))
        self.assertFalse(mgr.verify_request(s["token"], "", require_csrf=True))
        self.assertTrue(mgr.verify_request(s["token"], s["csrf_token"], require_csrf=True))
        self.assertTrue(mgr.verify_request(s["token"]))  # CSRF only required when asked

    def test_ttl_is_clamped_and_sessions_capped(self) -> None:
        mgr = LocalSessionManager(max_sessions=5)
        far = mgr.create_session(ttl_seconds=10**12)
        self.assertLessEqual(far["expires_at"] - far["created_at"], 24 * 3600)
        neg = mgr.create_session(ttl_seconds=-5)
        self.assertGreaterEqual(neg["expires_at"] - neg["created_at"], 60)
        for _ in range(20):
            mgr.create_session()
        self.assertLessEqual(mgr.active_session_count(), 5)

    def test_expiry_and_digest_only_storage(self) -> None:
        mgr = LocalSessionManager(min_ttl=1)
        s = mgr.create_session(ttl_seconds=1)
        self.assertNotIn(s["token"], json.dumps(list(mgr._sessions.keys())))
        self.assertTrue(mgr.verify_request(s["token"]))
        time.sleep(1.2)
        self.assertFalse(mgr.verify_request(s["token"]))

    def test_policy_cannot_be_silently_downgraded(self) -> None:
        mgr = LocalSessionManager()
        self.assertTrue(mgr.set_enforcement(True))
        self.assertFalse(mgr.set_enforcement(False))  # anonymous downgrade refused
        self.assertFalse(mgr.set_enforcement(False, "bogus", "bogus"))
        s = mgr.create_session()
        self.assertFalse(mgr.authorize_session_creation())  # anonymous can't mint sessions once enforced
        self.assertTrue(mgr.authorize_session_creation(s["token"], s["csrf_token"]))
        self.assertTrue(mgr.set_enforcement(False, s["token"], s["csrf_token"]))

    def test_remote_mode_is_locked_and_bootstrap_gated(self) -> None:
        mgr = LocalSessionManager()
        with self.assertRaises(ValueError):
            mgr.configure_remote("short")
        mgr.configure_remote("a-long-enough-bootstrap-secret")
        self.assertTrue(mgr.enforce_auth and mgr.locked)
        self.assertTrue(mgr.authorize_session_creation(bootstrap_secret="a-long-enough-bootstrap-secret"))
        self.assertFalse(mgr.authorize_session_creation(bootstrap_secret="wrong"))
        s = mgr.create_session()
        self.assertFalse(mgr.set_enforcement(False, s["token"], s["csrf_token"]))  # locked

    def test_label_is_sanitised(self) -> None:
        self.assertEqual(LocalSessionManager().create_session(label="<b>x</b>\n")["label"], "bxb")  # markup chars stripped


class TestHostOriginAndBind(unittest.TestCase):
    def test_host_allowlist_blocks_dns_rebinding_and_smuggling(self) -> None:
        allowed = parse_allowed_hosts()
        for ok in ("localhost:8000", "127.0.0.1", "[::1]:8000", "LOCALHOST"):
            self.assertTrue(is_allowed_host(ok, allowed), ok)
        for bad in ("evil.com", "evil.com:8000", "localhost.evil.com", "127.0.0.1@evil.com", "localhost/../x",
                    "", None, "localhost:99999x", "::1", "a b", "127.0.0.1:8000, evil.com"):
            self.assertFalse(is_allowed_host(bad, allowed), bad)
        self.assertIsNone(normalize_host("[zzz]:80"))

    def test_extra_hosts_and_wildcard_bind(self) -> None:
        self.assertIn("scan.lan", parse_allowed_hosts("scan.lan, "))
        self.assertNotIn("0.0.0.0", parse_allowed_hosts(None, "0.0.0.0"))
        self.assertIn("192.168.1.5", parse_allowed_hosts(None, "192.168.1.5"))

    def test_same_origin_check(self) -> None:
        self.assertTrue(is_same_origin(None, "localhost:8000"))
        self.assertTrue(is_same_origin("http://localhost:8000", "localhost:8000"))
        self.assertFalse(is_same_origin("http://localhost:3000", "localhost:8000"))  # other local app
        self.assertFalse(is_same_origin("https://evil.com", "localhost:8000"))
        self.assertFalse(is_same_origin("null", "localhost:8000"))
        self.assertFalse(is_same_origin("http://u:p@localhost:8000", "localhost:8000"))
        self.assertFalse(is_same_origin("https://proxy.lan", "localhost:8000"))
        self.assertTrue(is_same_origin("https://proxy.lan", "localhost:8000", {"proxy.lan"}))  # explicit allow-list

    def test_bind_policy(self) -> None:
        for ok in ("127.0.0.1", "localhost", "::1", "[::1]"):
            self.assertEqual(validate_bind_host(ok), ok)
        for bad in ("0.0.0.0", "192.168.1.9", "::", "example.com"):
            with self.assertRaises(ValueError):
                validate_bind_host(bad)
            self.assertEqual(validate_bind_host(bad, allow_remote=True), bad)
        with self.assertRaises(ValueError):
            validate_bind_host("  ")


class TestGuardMiddleware(unittest.TestCase):
    def _call(self, mgr, method="GET", path="/api/x", headers=None, host="localhost:8000"):
        seen = {}

        async def app(scope, receive, send):
            seen["reached"] = True
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"{}"})

        guard = LocalGuardMiddleware(app, allowed_hosts=parse_allowed_hosts(), session_manager=mgr)
        hdrs = [(b"host", host.encode())] if host is not None else []
        hdrs += [(k.lower().encode(), v.encode()) for k, v in (headers or {}).items()]
        out = []

        async def send(m):
            out.append(m)

        async def receive():
            return {"type": "http.request", "body": b""}

        asyncio.run(guard({"type": "http", "method": method, "path": path, "headers": hdrs}, receive, send))
        start = next(m for m in out if m["type"] == "http.response.start")
        return start["status"], dict(start["headers"]), bool(seen)

    def test_rejects_bad_host_before_reaching_app(self) -> None:
        status, _, reached = self._call(LocalSessionManager(), host="evil.com")
        self.assertEqual(status, 400)
        self.assertFalse(reached)

    def test_blocks_cross_site_post_and_form_content_type(self) -> None:
        mgr = LocalSessionManager()
        self.assertEqual(self._call(mgr, "POST", headers={"Origin": "https://evil.com", "Content-Type": "application/json"})[0], 403)
        self.assertEqual(self._call(mgr, "POST", headers={"Sec-Fetch-Site": "cross-site"})[0], 403)
        self.assertEqual(self._call(mgr, "POST", headers={"Content-Type": "text/plain", "Content-Length": "12"})[0], 415)
        self.assertEqual(self._call(mgr, "POST", headers={"Content-Type": "application/x-www-form-urlencoded", "Content-Length": "3"})[0], 415)
        self.assertEqual(self._call(mgr, "POST", headers={"Content-Type": "application/json", "Content-Length": "2",
                                                          "Origin": "http://localhost:8000"})[0], 200)
        self.assertEqual(self._call(mgr, "POST")[0], 200)  # bodyless non-browser client

    def test_auth_enforced_on_every_api_route_but_not_public_ones(self) -> None:
        mgr = LocalSessionManager(enforce_by_default=True)
        s = mgr.create_session()
        self.assertEqual(self._call(mgr, "GET", "/api/evidence")[0], 401)
        self.assertEqual(self._call(mgr, "POST", "/api/chat/search")[0], 401)
        self.assertEqual(self._call(mgr, "GET", "/api/report/pdf")[0], 401)
        self.assertEqual(self._call(mgr, "GET", "/api/status")[0], 200)
        self.assertEqual(self._call(mgr, "POST", "/api/auth/session")[0], 200)
        self.assertEqual(self._call(mgr, "GET", "/")[0], 200)  # static UI shell
        ok = {"X-WRE-Token": s["token"]}
        self.assertEqual(self._call(mgr, "GET", "/api/evidence", ok)[0], 200)
        # unsafe methods additionally need the CSRF token (fail-closed)
        self.assertEqual(self._call(mgr, "POST", "/api/scan", ok)[0], 401)
        self.assertEqual(self._call(mgr, "POST", "/api/scan", {**ok, "X-CSRF-Token": s["csrf_token"]})[0], 200)

    def test_invalid_token_rejected_even_when_enforcement_is_off(self) -> None:
        self.assertEqual(self._call(LocalSessionManager(), "GET", "/api/evidence", {"X-WRE-Token": "nope"})[0], 401)

    def test_security_headers_present(self) -> None:
        _, headers, _ = self._call(LocalSessionManager(), "GET", "/")
        self.assertIn(b"frame-ancestors 'none'", headers[b"content-security-policy"])
        self.assertEqual(headers[b"x-frame-options"], b"DENY")
        self.assertEqual(headers[b"x-content-type-options"], b"nosniff")
        self.assertEqual(self._call(LocalSessionManager(), "GET", "/api/evidence")[1][b"cache-control"], b"no-store")


class TestCsvInjection(unittest.TestCase):
    def test_sanitize_cell(self) -> None:
        for evil in ("=cmd|' /C calc'!A0", "+SUM(1)", "-2+3+cmd", "@SUM(A1)", "\t=1", " =1+1", "=HYPERLINK(\"http://x\")"):
            self.assertTrue(str(sanitize_csv_cell(evil)).startswith("'"), evil)
        for fine in ("hello", "2026-10-01", "-12", "+919800000000", "", 5, 3.5, True):
            self.assertEqual(sanitize_csv_cell(fine), fine)
        self.assertEqual(sanitize_csv_cell(None), "")

    def test_chat_csv_export_is_neutralised(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            msgs = [{"id": "1", "timestamp": "t", "sender": "=evil()", "text": "@SUM(1)", "sha256": "x"}]
            path = export_chat_records(msgs, td, fmt="csv")
            row = next(csv.DictReader(io.StringIO(path.read_text(encoding="utf-8"))))
            self.assertEqual(row["sender"], "'=evil()")
            self.assertEqual(row["text"], "'@SUM(1)")
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_inventory_csv_filename_is_neutralised(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            report = {"entries": [{"name": "=cmd.jpg", "relative_path": "@x/=cmd.jpg", "path": "/a/=cmd.jpg", "kind": "media"}]}
            text = write_csv_inventory(report, td).read_text(encoding="utf-8")
            row = next(csv.DictReader(io.StringIO(text)))
            self.assertEqual(row["name"], "'=cmd.jpg")
            self.assertEqual(row["relative_path"], "'@x/=cmd.jpg")

    def test_pdf_export_writes_every_record(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            msgs = [{"id": str(i), "timestamp": "t", "sender": "s", "text": "m" * 30} for i in range(450)]
            path = export_chat_records(msgs, td, fmt="pdf")
            self.assertGreater(path.stat().st_size, 5000)
            self.assertGreaterEqual(path.read_bytes().count(b"/Type /Page\n") + path.read_bytes().count(b"/Type /Page "), 3)


class TestThumbnailInjection(unittest.TestCase):
    def test_svg_fallback_escapes_hostile_file_names(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / 'x"><svg onload=alert(1)>.jpg'
            src.write_bytes(b"not really an image")
            res = generate_media_thumbnail(src, Path(td) / "thumbs")
            self.assertEqual(res["method"], "svg_badge")
            svg = Path(res["thumbnail_path"]).read_text()
            self.assertNotIn('x"><svg', svg)
            self.assertIn("&lt;svg", svg)
            import xml.dom.minidom
            xml.dom.minidom.parseString(svg)  # still well-formed XML
            self.assertEqual(stat.S_IMODE(Path(res["thumbnail_path"]).stat().st_mode), 0o600)

    def test_same_stem_in_two_folders_does_not_collide(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            a, b = Path(td, "a"), Path(td, "b")
            a.mkdir(); b.mkdir()
            (a / "IMG.jpg").write_bytes(b"1"); (b / "IMG.jpg").write_bytes(b"2")
            ta = generate_media_thumbnail(a / "IMG.jpg", Path(td, "t"))["thumbnail_path"]
            tb = generate_media_thumbnail(b / "IMG.jpg", Path(td, "t"))["thumbnail_path"]
            self.assertNotEqual(ta, tb)

    def test_real_image_and_restricted_formats(self) -> None:
        from PIL import Image
        with tempfile.TemporaryDirectory() as td:
            ok = Path(td, "ok.png"); Image.new("RGB", (400, 300), "red").save(ok)
            self.assertEqual(generate_media_thumbnail(ok, Path(td, "t"))["method"], "pillow_jpeg")
            # EPS content disguised as .jpg must NOT reach Pillow's Ghostscript-backed plugin
            eps = Path(td, "evil.jpg"); eps.write_bytes(b"%!PS-Adobe-3.0 EPSF-3.0\n%%BoundingBox: 0 0 10 10\n")
            self.assertEqual(generate_media_thumbnail(eps, Path(td, "t"))["method"], "svg_badge")

    def test_preview_disposition(self) -> None:
        self.assertEqual(preview_disposition("image/png"), "inline")
        self.assertEqual(preview_disposition("application/pdf"), "attachment")
        self.assertEqual(preview_disposition("text/plain"), "attachment")


class TestDecryptorHardening(unittest.TestCase):
    def test_decompression_bomb_is_refused(self) -> None:
        bomb = zlib.compress(b"\0" * (64 * 1024 * 1024))
        self.assertLess(len(bomb), 100_000)
        with self.assertRaises(ValueError):
            bounded_zlib_decompress(bomb, 1024 * 1024)
        self.assertEqual(bounded_zlib_decompress(zlib.compress(b"abc"), 10), b"abc")
        with self.assertRaises(zlib.error):
            bounded_zlib_decompress(zlib.compress(b"abcdef" * 100)[:-6], 10_000)

    def test_bomb_inside_encrypted_backup(self) -> None:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        with tempfile.TemporaryDirectory() as td:
            key = bytes(range(32))
            db = Path(td, "p.db"); data = _make_db(db)
            enc = Path(td, "msgstore.db.crypt14")
            create_synthetic_crypt_fixture("crypt14", data, key, enc)
            raw = enc.read_bytes()
            bomb = zlib.compress(b"SQLite format 3\x00" + b"\0" * (32 * 1024 * 1024))
            raw = raw[:82] + AESGCM(key).encrypt(b"\x22" * 12, bomb, None)
            enc.write_bytes(raw)
            with self.assertRaises(ValueError):
                decrypt_backup_with_user_key(enc, key.hex(), Path(td, "o.db"), max_output_bytes=1024 * 1024)
            self.assertFalse(Path(td, "o.db").exists())

    def test_api_mode_never_treats_key_as_a_path(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            secret_file = Path(td, "key"); secret_file.write_bytes(b"\x01" * 32)
            self.assertTrue(parse_user_key(str(secret_file))["valid"])  # CLI / library use still works
            with self.assertRaises(ValueError) as ctx:
                parse_user_key(str(secret_file), allow_path=False)
            self.assertIn("64 hex", str(ctx.exception))
            with self.assertRaises(ValueError):
                parse_user_key("/etc/passwd", allow_path=False)

    def test_decrypted_database_is_owner_only_and_symlink_output_refused(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            key = bytes(range(32)); db = Path(td, "p.db"); data = _make_db(db)
            enc = Path(td, "m.db.crypt15"); create_synthetic_crypt_fixture("crypt15", data, key, enc)
            out = Path(td, "o.db")
            decrypt_backup_with_user_key(enc, key.hex(), out)
            self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)
            link = Path(td, "link.db"); link.symlink_to(out)
            with self.assertRaises(ValueError):
                decrypt_backup_with_user_key(enc, key.hex(), link)


class TestExportHardening(unittest.TestCase):
    def _setup(self, td: str):
        src = Path(td, "src"); src.mkdir()
        (src / "IMG-1.jpg").write_bytes(b"\xff\xd8\xff" + b"A" * 64)
        return src

    def test_roundtrip_certificate_and_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            src = self._setup(td); dst = Path(td, "dst")
            res = verified_export(src, [str(src / "IMG-1.jpg")], dst, signing_key="k" * 32)
            self.assertEqual(res["verified_count"], 1)
            self.assertEqual(res["manifest_format"], "json-v2")
            self.assertTrue(verify_certificate(res, "k" * 32)["valid"])
            self.assertFalse(verify_certificate(res, "x" * 32)["valid"])  # wrong key
            self.assertIsNone(verify_certificate(res)["signature_valid"])  # key not supplied
            (dst / "IMG-1.jpg").write_bytes(b"tampered")
            self.assertFalse(verify_certificate(res, "k" * 32)["valid"])  # file changed after export
            forged = json.loads(json.dumps(res)); forged["results"][0]["source"] = "/elsewhere"
            self.assertFalse(verify_certificate(forged, "k" * 32, check_files=False)["valid"])

    def test_legacy_manifest_still_verifies(self) -> None:
        import hashlib
        r = {"source": "/a", "destination": "/b", "source_sha256": "1", "destination_sha256": "1", "source_sha512": "2", "verified": True}
        line = "/a|/b|1|1|2|True".encode()
        cert = {"results": [r], "manifest_sha256": hashlib.sha256(line).hexdigest(), "manifest_sha512": hashlib.sha512(line).hexdigest()}
        self.assertTrue(verify_certificate(cert, check_files=False)["valid"])

    def test_pipe_in_filename_cannot_forge_manifest_line(self) -> None:
        from wtk.verification import canonical_manifest_bytes
        a = [{"source": "a|b", "destination": "c", "verified": True}]
        b = [{"source": "a", "destination": "b|c", "verified": True}]
        self.assertNotEqual(canonical_manifest_bytes(a), canonical_manifest_bytes(b))
        self.assertEqual(canonical_manifest_bytes(a, "legacy").count(b"|") , canonical_manifest_bytes(b, "legacy").count(b"|"))

    def test_destination_policy(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            src = self._setup(td)
            with self.assertRaises(ValueError):
                validate_export_destination(src / "inside", src)
            with self.assertRaises(ValueError):
                validate_export_destination("/etc/cron.d", src)
            with self.assertRaises(ValueError):
                validate_export_destination(Path.home() / ".ssh", src)
            real = Path(td, "real"); real.mkdir(); link = Path(td, "lnk"); link.symlink_to(real)
            with self.assertRaises(ValueError):
                validate_export_destination(link, src)
            self.assertEqual(validate_export_destination(Path(td, "ok"), src), Path(td, "ok").resolve())

    def test_existing_or_symlinked_target_is_never_overwritten(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            src = self._setup(td); dst = Path(td, "dst"); dst.mkdir()
            victim = Path(td, "victim.txt"); victim.write_text("keep me")
            (dst / "IMG-1.jpg").symlink_to(victim)
            res = verified_export(src, [str(src / "IMG-1.jpg")], dst)
            self.assertEqual(res["verified_count"], 0)
            self.assertEqual(victim.read_text(), "keep me")

    def test_exported_file_keeps_mtime_and_is_private(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            src = self._setup(td); f = src / "IMG-1.jpg"; os.utime(f, (1_600_000_000, 1_600_000_000))
            res = verified_export(src, [str(f)], Path(td, "dst"))
            out = Path(res["results"][0]["destination"])
            self.assertEqual(int(out.stat().st_mtime), 1_600_000_000)
            self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)

    def test_short_signing_key_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            src = self._setup(td)
            with self.assertRaises(ValueError):
                verified_export(src, [str(src / "IMG-1.jpg")], Path(td, "d"), signing_key="1234")


class TestTempStoreAndFiles(unittest.TestCase):
    def test_aes_gcm_roundtrip_tamper_and_foreign_paths(self) -> None:
        store = EncryptedTempStore()
        p = store.write_encrypted_temp(b"secret" * 100, suffix="/../evil")
        self.assertEqual(p.parent, Path(tempfile.gettempdir()))
        self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o600)
        self.assertEqual(store.read_encrypted_temp(p), b"secret" * 100)
        self.assertNotIn(b"secret", p.read_bytes())
        raw = bytearray(p.read_bytes()); raw[-1] ^= 1; p.write_bytes(bytes(raw))
        with self.assertRaises(ValueError):
            store.read_encrypted_temp(p)
        other = Path(tempfile.mkstemp()[1])
        try:
            with self.assertRaises(ValueError):
                store.read_encrypted_temp(other)
        finally:
            other.unlink()
        self.assertGreaterEqual(store.cleanup_all(), 1)
        self.assertFalse(p.exists())

    def test_write_private_file_refuses_symlink_and_existing_when_exclusive(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            target = Path(td, "a.txt"); write_private_file(target, "x")
            with self.assertRaises(FileExistsError):
                write_private_file(target, "y", exclusive=True)
            link = Path(td, "l.txt"); link.symlink_to(target)
            with self.assertRaises(OSError):
                write_private_file(link, "z")
            self.assertEqual(target.read_text(), "x")


class TestSqliteAndDeps(unittest.TestCase):
    def test_untrusted_schema_is_not_trusted(self) -> None:
        from wtk.security import open_sqlite_readonly
        with tempfile.TemporaryDirectory() as td:
            db = Path(td, "x.db"); _make_db(db)
            conn = open_sqlite_readonly(db)
            self.assertEqual(conn.execute("PRAGMA trusted_schema").fetchone()[0], 0)
            with self.assertRaises(sqlite3.OperationalError):
                conn.execute("INSERT INTO messages (data) VALUES ('x')")
            conn.close()

    def test_version_comparison(self) -> None:
        self.assertTrue(depcheck.version_at_least("13.0.0", "13.0.0"))
        self.assertTrue(depcheck.version_at_least("50.0.2", "50.0.0"))
        self.assertTrue(depcheck.version_at_least("5.1.3.post1", "5.1.3"))
        self.assertFalse(depcheck.version_at_least("5.0.1", "5.1.3"))
        self.assertFalse(depcheck.version_at_least("13.0.0rc1", "13.0.0"))
        self.assertFalse(depcheck.version_at_least("1.0", "1.0.1"))

    def test_floor_check_and_cap_detection(self) -> None:
        def fake(name):
            return {"pillow": "12.3.0", "cryptography": "50.0.2", "reportlab": "5.1.3"}[name]
        res = depcheck.check_installed({k: v for k, v in depcheck.MIN_SAFE_VERSIONS.items() if k in ("pillow", "cryptography", "reportlab")}, fake)
        self.assertEqual(res["status"], "vulnerable")
        self.assertEqual([p["package"] for p in res["packages"] if p["status"] != "ok"], ["pillow"])
        caps = depcheck.check_requirement_caps(["cryptography>=42.0,<45.0", "Pillow>=10,<12", "reportlab>=4,<5.0", "fastapi>=0.137.2,<1.0"])
        self.assertEqual(sorted(c["package"] for c in caps), ["cryptography", "pillow", "reportlab"])

    def test_shipped_requirements_have_no_blocking_caps(self) -> None:
        reqs = (Path(__file__).resolve().parent.parent / "requirements.txt").read_text().splitlines()
        self.assertEqual(depcheck.check_requirement_caps(reqs), [])


if __name__ == "__main__":
    unittest.main()
