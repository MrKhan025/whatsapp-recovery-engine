"""End-to-end API, session/CSRF, CLI, and main.py entrypoint tests for WhatsApp Recovery Engine v2.0."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from wtk.api import app
from wtk.cli import main as cli_main
from wtk.sample_bootstrap import ensure_sample_data


# The request guard only accepts loopback Host headers; TestClient defaults to "testserver".
client = TestClient(app, base_url="http://localhost")


class TestApiAndCliV2(unittest.TestCase):
    def test_api_status_and_dashboard_12_sections(self) -> None:
        r = client.get("/api/status")
        self.assertEqual(r.status_code, 200)
        body = r.json()
        self.assertEqual(body["status"], "ok")
        self.assertEqual(body["version"], "2.1.0")

        html = client.get("/")
        self.assertEqual(html.status_code, 200)
        for section_id in (
            "tab-overview",
            "tab-workspace",
            "tab-chat",
            "tab-backup",
            "tab-media",
            "tab-timeline",
            "tab-adb",
            "tab-evidence",
            "tab-verify",
            "tab-reports",
            "tab-security",
            "tab-settings",
        ):
            self.assertIn(section_id, html.text)

    def test_api_session_csrf_and_security_audit(self) -> None:
        sess_res = client.post("/api/auth/session", json={"label": "pytest-client"})
        self.assertEqual(sess_res.status_code, 200)
        sess = sess_res.json()
        self.assertIn("token", sess)
        self.assertIn("csrf_token", sess)

        sec_res = client.get("/api/security-audit")
        self.assertEqual(sec_res.status_code, 200)
        sec_data = sec_res.json()
        self.assertTrue(sec_data["loopback_only_default"])
        self.assertFalse(sec_data["telemetry_enabled"])

    def test_api_scan_compare_preview_verify_and_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            sample_root = ensure_sample_data(tmp_path / "samples")
            snap_v1 = sample_root / "snapshot_v1"
            snap_v2 = sample_root / "snapshot_v2"

            scan_1 = client.post("/api/scan", json={"source": str(snap_v1)})
            self.assertEqual(scan_1.status_code, 200)

            scan_2 = client.post("/api/scan", json={"source": str(snap_v2)})
            self.assertEqual(scan_2.status_code, 200)
            scan_data = scan_2.json()
            self.assertIn(scan_data["recovery_estimate"]["readiness"], ("Low", "Medium", "High"))
            self.assertIn("forensic_ai", scan_data)

            snaps = client.get("/api/snapshots").json()["snapshots"]
            self.assertGreaterEqual(len(snaps), 2)

            cmp_res = client.post(
                "/api/compare",
                json={"old": snaps[-2]["path"], "new": snaps[-1]["path"]},
            )
            self.assertEqual(cmp_res.status_code, 200)

            target_media = str(snap_v2 / "Media" / "WhatsApp Images" / "IMG-20261001-WA0001.jpg")
            target_db = str(snap_v2 / "Databases" / "msgstore.db")
            dest_dir = tmp_path / "api_exports"

            prev_res = client.post(
                "/api/export/preview",
                json={
                    "paths": [target_media],
                    "destination": str(dest_dir),
                },
            )
            self.assertEqual(prev_res.status_code, 200)
            self.assertEqual(prev_res.json()["ready_count"], 1)

            ver_res = client.post(
                "/api/export",
                json={
                    "paths": [target_media],
                    "destination": str(dest_dir),
                    "signing_key": "11" * 32,
                },
            )
            self.assertEqual(ver_res.status_code, 200)
            ver_data = ver_res.json()
            self.assertEqual(ver_data["verified_count"], 1)

            ev_reg = client.post(
                "/api/evidence/register",
                json={
                    "path": target_db,
                    "category": "sqlite_database",
                    "notes": "Primary chat database",
                    "operator": "api_test",
                },
            )
            self.assertEqual(ev_reg.status_code, 200)
            ev_id = ev_reg.json()["evidence_id"]

            ev_ver = client.post("/api/evidence/verify", json={"evidence_id": ev_id})
            self.assertEqual(ev_ver.status_code, 200)
            self.assertTrue(ev_ver.json()["verified"])

            man_res = client.post("/api/evidence/manifest", json={"signing_key": "22" * 32})
            self.assertEqual(man_res.status_code, 200)
            self.assertEqual(man_res.json()["verification_mode"], "cryptographically_signed_hmac_sha256")

    def test_api_rejects_unauthorized_path_traversal(self) -> None:
        bad_preview = client.get("/api/preview", params={"path": "../../etc/passwd"})
        self.assertIn(bad_preview.status_code, (400, 403))

    def test_guard_rejects_dns_rebinding_cross_site_and_form_posts(self) -> None:
        self.assertEqual(client.get("/api/status", headers={"Host": "evil.example"}).status_code, 400)
        self.assertEqual(
            client.post("/api/scan", json={"source": "."}, headers={"Origin": "https://evil.example"}).status_code, 403
        )
        self.assertEqual(
            client.post("/api/scan", content="source=.", headers={"Content-Type": "application/x-www-form-urlencoded"}).status_code,
            415,
        )

    def test_security_headers_and_no_wildcard_cors(self) -> None:
        r = client.get("/")
        self.assertEqual(r.headers["x-frame-options"], "DENY")
        self.assertIn("frame-ancestors 'none'", r.headers["content-security-policy"])
        self.assertNotIn("access-control-allow-origin", r.headers)

    def test_auth_policy_cannot_be_disabled_anonymously(self) -> None:
        from wtk.security import SESSION_MANAGER

        try:
            on = client.post("/api/auth/policy", json={"enforce_auth": True})
            self.assertEqual(on.status_code, 200)
            sess = on.json()["session"]
            hdrs = {"X-WRE-Token": sess["token"], "X-CSRF-Token": sess["csrf_token"]}
            # every API route now needs a session...
            self.assertEqual(client.get("/api/evidence").status_code, 401)
            self.assertEqual(client.get("/api/evidence", headers=hdrs).status_code, 200)
            # ...an anonymous caller can neither mint sessions nor relax the policy
            self.assertEqual(client.post("/api/auth/session", json={}).status_code, 401)
            self.assertEqual(client.post("/api/auth/policy", json={"enforce_auth": False}).status_code, 403)
            # an authenticated one can
            self.assertEqual(client.post("/api/auth/policy", json={"enforce_auth": False}, headers=hdrs).status_code, 200)
        finally:
            SESSION_MANAGER.enforce_auth = False

    def test_decrypt_endpoint_rejects_key_given_as_file_path(self) -> None:
        res = client.post("/api/backup/decrypt-key", json={"encrypted_path": "/nonexistent", "key": "/etc/passwd"})
        self.assertEqual(res.status_code, 400)

    def test_cli_entrypoints(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            sample_root = ensure_sample_data(tmp_path / "cli_samples")
            cli_main(["scan", "--source", str(sample_root / "snapshot_v2"), "--output", str(tmp_path / "cli_out")])
            self.assertTrue((tmp_path / "cli_out" / "recovery-scan.json").exists())


if __name__ == "__main__":
    unittest.main()
