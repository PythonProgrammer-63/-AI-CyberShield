"""End-to-end tests for AuthService, AuditService, SettingsService, and DashboardService."""

from __future__ import annotations

import unittest
from pathlib import Path

from backend.exceptions import AccountLockedError, AuthenticationError, ValidationError
from backend.services.app_context import create_app_context
from backend.services.audit_service import sanitize_metadata
from config.settings import AppConfig


class TestAuthAndServices(unittest.TestCase):
    def setUp(self) -> None:
        cfg = AppConfig(
            db_path=Path(":memory:"),
            log_file_path=Path("/tmp/cybershield_test.log"),
            max_failed_login_attempts=3,
            lockout_duration_minutes=10,
            scrypt_n=1024,
            scrypt_r=8,
            scrypt_p=1,
        )
        self.ctx = create_app_context(config_override=cfg)

    def tearDown(self) -> None:
        self.ctx.close()

    def test_register_login_validate_and_logout(self) -> None:
        reg = self.ctx.auth.register_user(
            username="soham_sec",
            email="soham@example.com",
            full_name="Soham Analyst",
            password="Str0ng!Cyber#2026",
            confirm_password="Str0ng!Cyber#2026",
        )
        self.assertEqual(reg.user.username, "soham_sec")
        self.assertNotIn("Str0ng", reg.raw_token)

        # Stored session token must be hashed, never plaintext.
        self.assertIsNone(self.ctx.sessions.get_by_token_hash(reg.raw_token))
        checked = self.ctx.auth.validate_session(reg.raw_token)
        self.assertEqual(checked.user.id, reg.user.id)

        # Login with email (case-insensitive) works.
        logged_in = self.ctx.auth.login("SOHAM@example.com", "Str0ng!Cyber#2026")
        self.assertEqual(logged_in.user.id, reg.user.id)

        self.ctx.auth.logout(logged_in.raw_token)
        with self.assertRaises(AuthenticationError):
            self.ctx.auth.validate_session(logged_in.raw_token)

    def test_lockout_after_repeated_failed_logins(self) -> None:
        self.ctx.auth.register_user(
            "locktest",
            "lock@example.com",
            "Lock Tester",
            "Str0ng!Cyber#2026",
            "Str0ng!Cyber#2026",
        )
        for _ in range(2):
            with self.assertRaises(AuthenticationError):
                self.ctx.auth.login("locktest", "Wrong!Pass123")
        with self.assertRaises(AccountLockedError):
            self.ctx.auth.login("locktest", "Wrong!Pass123")
        # Even the right password must be rejected while locked.
        with self.assertRaises(AccountLockedError):
            self.ctx.auth.login("locktest", "Str0ng!Cyber#2026")

    def test_change_password_revokes_sessions(self) -> None:
        reg = self.ctx.auth.register_user(
            "pwchange",
            "pw@example.com",
            "Password User",
            "OldStr0ng!Pass#1",
            "OldStr0ng!Pass#1",
        )
        with self.assertRaises(ValidationError):
            self.ctx.auth.change_password(reg.raw_token, "OldStr0ng!Pass#1", "Mismatch!123", "Other!123")

        self.ctx.auth.change_password(
            reg.raw_token,
            "OldStr0ng!Pass#1",
            "NewStr0ng!Pass#2",
            "NewStr0ng!Pass#2",
        )
        with self.assertRaises(AuthenticationError):
            self.ctx.auth.validate_session(reg.raw_token)
        new_login = self.ctx.auth.login("pwchange", "NewStr0ng!Pass#2")
        self.assertEqual(new_login.user.id, reg.user.id)

    def test_settings_audit_sanitization_and_dashboard_snapshot(self) -> None:
        sanitized = sanitize_metadata(
            {"password": "secret", "session_token": "tok", "theme_mode": "oled"}
        )
        self.assertEqual(sanitized["password"], "[REDACTED]")
        self.assertEqual(sanitized["session_token"], "[REDACTED]")
        self.assertEqual(sanitized["theme_mode"], "oled")

        reg = self.ctx.auth.register_user(
            "dashuser",
            "dash@example.com",
            "Dash Analyst",
            "Str0ng!Cyber#2026",
            "Str0ng!Cyber#2026",
        )
        updated = self.ctx.settings.update_settings(
            user=reg.user,
            theme_mode="oled",
            session_timeout_minutes=45,
            max_failed_login_attempts=4,
            lockout_duration_minutes=20,
            audit_logging_enabled=True,
            auto_lock_on_background=True,
        )
        self.assertEqual(updated.theme_mode, "oled")

        snapshot = self.ctx.dashboard.build_snapshot(reg.user, updated)
        self.assertEqual(snapshot.active_sessions, 1)
        self.assertEqual(snapshot.posture_score, 100)
        self.assertGreaterEqual(len(snapshot.recent_events), 2)
        self.assertTrue(snapshot.modules)
        self.assertTrue(all(m.status == "Active" for m in snapshot.modules))


if __name__ == "__main__":
    unittest.main()
