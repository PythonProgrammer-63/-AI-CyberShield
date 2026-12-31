"""Integration tests for EncryptionManager, SecureVault, PrivacyAuditor, Scheduler, Alerts, RateLimiter, and Reports."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from backend.api.fastapi_app import SlidingWindowRateLimiter
from backend.exceptions import CyberShieldError, ValidationError
from backend.services.app_context import create_app_context
from config.settings import AppConfig


class TestPrivacyAndOps(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        cfg = AppConfig(
            db_path=Path(":memory:"),
            log_file_path=Path(self._tmp.name) / "cs.log",
            reports_dir=Path(self._tmp.name) / "reports",
            scrypt_n=1024,
        )
        self.ctx = create_app_context(config_override=cfg)
        self.auth = self.ctx.auth.register_user("opsuser", "ops@example.com", "Ops User", "Str0ng!Pass#2026", "Str0ng!Pass#2026")

    def tearDown(self) -> None:
        self.ctx.close()
        self._tmp.cleanup()

    def test_vault_roundtrip_and_wrong_passphrase_rejected(self) -> None:
        self.ctx.vault.put(self.auth.user.id, "incident_note", "Top secret IOC list", "VaultPass!123")
        raw_row = self.ctx.module_repo.get_vault_item(self.auth.user.id, "incident_note")
        self.assertIsNotNone(raw_row)
        self.assertNotIn("Top secret IOC list", raw_row["ciphertext"])

        recovered = self.ctx.vault.get(self.auth.user.id, "incident_note", "VaultPass!123")
        self.assertEqual(recovered, "Top secret IOC list")

        with self.assertRaises(CyberShieldError):
            self.ctx.vault.get(self.auth.user.id, "incident_note", "WrongPass!999")

    def test_privacy_auditor_flags_excessive_permissions(self) -> None:
        entry = self.ctx.privacy.add_and_audit(
            self.auth.user.id,
            data_category="Mobile App",
            service_or_app="Flashlight",
            sensitivity="high",
            raw_permissions="READ_SMS, BIND_ACCESSIBILITY_SERVICE, ACCESS_FINE_LOCATION",
        )
        self.assertEqual(entry["risk_level"], "CRITICAL")
        self.assertLess(self.ctx.privacy.overall_privacy_score(self.auth.user.id), 40)

    def test_scheduler_and_alert_confirmation_gate(self) -> None:
        self.ctx.vulnerabilities.review_source_code(self.auth.user.id, "eval(x)")
        self.ctx.scheduler.add_job(self.auth.user.id, "Vuln Check", "vulnerability_summary", interval_minutes=60)
        job = self.ctx.scheduler.list_jobs(self.auth.user.id)[0]
        alert_id = self.ctx.scheduler.run_job_now(self.auth.user.id, job)
        self.assertIsNotNone(alert_id)

        with self.assertRaises(ValidationError):
            self.ctx.alerts.resolve_with_confirmation(self.auth.user.id, int(alert_id), user_confirmed=False)
        self.ctx.alerts.resolve_with_confirmation(self.auth.user.id, int(alert_id), user_confirmed=True)
        alert = self.ctx.alerts.list_alerts(self.auth.user.id)[0]
        self.assertEqual(alert["status"], "resolved")

    def test_report_exports_pdf_json_txt(self) -> None:
        pdf_path = self.ctx.reports.export_report(self.auth.user, fmt="pdf")
        json_path = self.ctx.reports.export_report(self.auth.user, fmt="json")
        txt_path = self.ctx.reports.export_report(self.auth.user, fmt="txt")
        self.assertTrue(pdf_path.exists())
        self.assertTrue(pdf_path.read_bytes().startswith(b"%PDF-1.4"))
        self.assertTrue(json_path.exists())
        self.assertTrue(txt_path.exists())

    def test_api_rate_limiter(self) -> None:
        limiter = SlidingWindowRateLimiter(max_requests=2, window_seconds=60)
        self.assertTrue(limiter.allow("client1"))
        self.assertTrue(limiter.allow("client1"))
        self.assertFalse(limiter.allow("client1"))
        self.assertTrue(limiter.allow("client2"))


if __name__ == "__main__":
    unittest.main()
