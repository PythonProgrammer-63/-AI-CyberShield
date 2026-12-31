"""Integration tests for SQLite DatabaseManager and repositories."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from backend.database.connection import DatabaseManager, SCHEMA_VERSION
from backend.database.models import UserSettings
from backend.database.repositories import AuditLogRepository, SessionRepository, UserRepository
from backend.exceptions import DuplicateAccountError


class TestDatabaseLayer(unittest.TestCase):
    def test_file_sqlite_uses_wal_and_applies_migration(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "test.db"
            db = DatabaseManager(db_path)
            self.assertEqual(db.get_schema_version(), SCHEMA_VERSION)
            self.assertEqual(db.get_journal_mode(), "WAL")
            # Re-initializing schema must remain idempotent.
            db.initialize_schema()
            self.assertEqual(db.get_schema_version(), SCHEMA_VERSION)
            db.close()

    def test_duplicate_username_or_email_rejected(self) -> None:
        db = DatabaseManager(":memory:")
        try:
            users = UserRepository(db)
            defaults = UserSettings(user_id=0)
            users.create_user("analyst1", "a@example.com", "Alice", "$scrypt$h1", "scrypt", defaults)
            with self.assertRaises(DuplicateAccountError):
                users.create_user("ANALYST1", "b@example.com", "Bob", "$scrypt$h2", "scrypt", defaults)
            with self.assertRaises(DuplicateAccountError):
                users.create_user("analyst2", "A@EXAMPLE.COM", "Carol", "$scrypt$h3", "scrypt", defaults)
        finally:
            db.close()

    def test_sql_injection_string_handled_safely(self) -> None:
        db = DatabaseManager(":memory:")
        try:
            users = UserRepository(db)
            audit = AuditLogRepository(db)
            users.create_user("safeuser", "safe@example.com", "Safe User", "$scrypt$h", "scrypt", UserSettings(0))
            self.assertIsNone(users.get_auth_record_by_identifier("' OR '1'='1"))
            audit.append(None, "x", "TEST", "INFO", "'; DROP TABLE users; --")
            self.assertEqual(users.count_users(), 1)
        finally:
            db.close()

    def test_session_revoke_all(self) -> None:
        db = DatabaseManager(":memory:")
        try:
            users = UserRepository(db)
            sessions = SessionRepository(db)
            user = users.create_user("u1", "u1@example.com", "User One", "$scrypt$h", "scrypt", UserSettings(0))
            sessions.create_session(user.id, "hash_a", "devA", "2099-01-01T00:00:00+00:00")
            sessions.create_session(user.id, "hash_b", "devB", "2099-01-01T00:00:00+00:00")
            self.assertEqual(sessions.count_active_for_user(user.id, "2026-01-01T00:00:00+00:00"), 2)
            revoked = sessions.revoke_all_for_user(user.id)
            self.assertEqual(revoked, 2)
            self.assertEqual(sessions.count_active_for_user(user.id, "2026-01-01T00:00:00+00:00"), 0)
        finally:
            db.close()


if __name__ == "__main__":
    unittest.main()
