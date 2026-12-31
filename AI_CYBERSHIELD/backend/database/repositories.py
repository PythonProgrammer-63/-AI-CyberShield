"""Parameterized SQLite repositories for users, sessions, settings, and audit logs."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone

from backend.database.connection import DatabaseManager
from backend.database.models import (
    AuditLogEntry,
    SessionRecord,
    User,
    UserAuthRecord,
    UserSettings,
)
from backend.exceptions import DuplicateAccountError


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _row_to_user(row: sqlite3.Row) -> User:
    return User(
        id=int(row["id"]),
        username=str(row["username"]),
        email=str(row["email"]),
        full_name=str(row["full_name"]),
        role=str(row["role"]),
        failed_attempts=int(row["failed_attempts"]),
        locked_until=str(row["locked_until"]) if row["locked_until"] else None,
        is_active=bool(row["is_active"]),
        created_at=str(row["created_at"]),
        updated_at=str(row["updated_at"]),
        last_login_at=str(row["last_login_at"]) if row["last_login_at"] else None,
        password_algo=str(row["password_algo"]),
    )


def _row_to_session(row: sqlite3.Row) -> SessionRecord:
    return SessionRecord(
        id=int(row["id"]),
        user_id=int(row["user_id"]),
        device_label=str(row["device_label"]),
        created_at=str(row["created_at"]),
        expires_at=str(row["expires_at"]),
        revoked_at=str(row["revoked_at"]) if row["revoked_at"] else None,
        last_seen_at=str(row["last_seen_at"]),
    )


def _row_to_settings(row: sqlite3.Row) -> UserSettings:
    return UserSettings(
        user_id=int(row["user_id"]),
        theme_mode=str(row["theme_mode"]),
        session_timeout_minutes=int(row["session_timeout_minutes"]),
        max_failed_login_attempts=int(row["max_failed_login_attempts"]),
        lockout_duration_minutes=int(row["lockout_duration_minutes"]),
        audit_logging_enabled=bool(row["audit_logging_enabled"]),
        auto_lock_on_background=bool(row["auto_lock_on_background"]),
        updated_at=str(row["updated_at"]),
    )


def _row_to_audit(row: sqlite3.Row) -> AuditLogEntry:
    raw_meta = str(row["metadata_json"] or "{}")
    try:
        parsed = json.loads(raw_meta)
        metadata = {str(k): str(v) for k, v in parsed.items()} if isinstance(parsed, dict) else {}
    except json.JSONDecodeError:
        metadata = {}
    return AuditLogEntry(
        id=int(row["id"]),
        user_id=int(row["user_id"]) if row["user_id"] is not None else None,
        username_snapshot=str(row["username_snapshot"]) if row["username_snapshot"] else None,
        event_type=str(row["event_type"]),
        severity=str(row["severity"]),
        summary=str(row["summary"]),
        metadata=metadata,
        created_at=str(row["created_at"]),
    )


class UserRepository:
    """Data access layer for user accounts."""

    def __init__(self, db: DatabaseManager) -> None:
        self._db = db

    def create_user(
        self,
        username: str,
        email: str,
        full_name: str,
        password_hash: str,
        password_algo: str,
        default_settings: UserSettings,
    ) -> User:
        now = utc_now_iso()
        try:
            with self._db.transaction() as conn:
                existing = conn.execute(
                    """
                    SELECT 1 FROM users
                    WHERE username = ? COLLATE NOCASE OR email = ? COLLATE NOCASE
                    LIMIT 1
                    """,
                    (username, email),
                ).fetchone()
                if existing is not None:
                    raise DuplicateAccountError(
                        "An account with that username or email already exists."
                    )
                cursor = conn.execute(
                    """
                    INSERT INTO users (
                        username, email, full_name, password_hash, password_algo,
                        role, failed_attempts, locked_until, is_active, created_at, updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, 'analyst', 0, NULL, 1, ?, ?)
                    """,
                    (username, email, full_name, password_hash, password_algo, now, now),
                )
                user_id = int(cursor.lastrowid)
                conn.execute(
                    """
                    INSERT INTO user_settings (
                        user_id, theme_mode, session_timeout_minutes,
                        max_failed_login_attempts, lockout_duration_minutes,
                        audit_logging_enabled, auto_lock_on_background, updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        user_id,
                        default_settings.theme_mode,
                        default_settings.session_timeout_minutes,
                        default_settings.max_failed_login_attempts,
                        default_settings.lockout_duration_minutes,
                        int(default_settings.audit_logging_enabled),
                        int(default_settings.auto_lock_on_background),
                        now,
                    ),
                )
                row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
                assert row is not None
                return _row_to_user(row)
        except Exception as exc:
            msg = str(exc).lower()
            if "unique constraint" in msg or "users.username" in msg or "users.email" in msg:
                raise DuplicateAccountError(
                    "An account with that username or email already exists."
                ) from exc
            raise

    def get_auth_record_by_identifier(self, identifier: str) -> UserAuthRecord | None:
        with self._db.transaction() as conn:
            row = conn.execute(
                """
                SELECT * FROM users
                WHERE username = ? COLLATE NOCASE OR email = ? COLLATE NOCASE
                LIMIT 1
                """,
                (identifier, identifier),
            ).fetchone()
            if row is None:
                return None
            return UserAuthRecord(user=_row_to_user(row), password_hash=str(row["password_hash"]))

    def get_auth_record_by_id(self, user_id: int) -> UserAuthRecord | None:
        with self._db.transaction() as conn:
            row = conn.execute("SELECT * FROM users WHERE id = ? LIMIT 1", (user_id,)).fetchone()
            if row is None:
                return None
            return UserAuthRecord(user=_row_to_user(row), password_hash=str(row["password_hash"]))

    def get_by_id(self, user_id: int) -> User | None:
        with self._db.transaction() as conn:
            row = conn.execute("SELECT * FROM users WHERE id = ? LIMIT 1", (user_id,)).fetchone()
            return _row_to_user(row) if row else None

    def count_users(self) -> int:
        with self._db.transaction() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()
            return int(row["cnt"]) if row else 0

    def record_failed_login(self, user_id: int, attempts: int, locked_until: str | None) -> None:
        now = utc_now_iso()
        with self._db.transaction() as conn:
            conn.execute(
                """
                UPDATE users
                SET failed_attempts = ?, locked_until = ?, updated_at = ?
                WHERE id = ?
                """,
                (attempts, locked_until, now, user_id),
            )

    def record_successful_login(
        self,
        user_id: int,
        new_password_hash: str | None = None,
        new_password_algo: str | None = None,
    ) -> None:
        now = utc_now_iso()
        with self._db.transaction() as conn:
            if new_password_hash and new_password_algo:
                conn.execute(
                    """
                    UPDATE users
                    SET failed_attempts = 0, locked_until = NULL,
                        last_login_at = ?, updated_at = ?,
                        password_hash = ?, password_algo = ?
                    WHERE id = ?
                    """,
                    (now, now, new_password_hash, new_password_algo, user_id),
                )
            else:
                conn.execute(
                    """
                    UPDATE users
                    SET failed_attempts = 0, locked_until = NULL,
                        last_login_at = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (now, now, user_id),
                )

    def update_password(self, user_id: int, password_hash: str, password_algo: str) -> None:
        now = utc_now_iso()
        with self._db.transaction() as conn:
            conn.execute(
                """
                UPDATE users
                SET password_hash = ?, password_algo = ?, updated_at = ?
                WHERE id = ?
                """,
                (password_hash, password_algo, now, user_id),
            )


class SessionRepository:
    """Data access layer for hashed authentication session tokens."""

    def __init__(self, db: DatabaseManager) -> None:
        self._db = db

    def create_session(
        self,
        user_id: int,
        token_hash: str,
        device_label: str,
        expires_at: str,
    ) -> SessionRecord:
        now = utc_now_iso()
        with self._db.transaction() as conn:
            cursor = conn.execute(
                """
                INSERT INTO sessions (user_id, token_hash, device_label, created_at, expires_at, last_seen_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (user_id, token_hash, device_label, now, expires_at, now),
            )
            session_id = int(cursor.lastrowid)
            row = conn.execute("SELECT * FROM sessions WHERE id = ?", (session_id,)).fetchone()
            assert row is not None
            return _row_to_session(row)

    def get_by_token_hash(self, token_hash: str) -> SessionRecord | None:
        with self._db.transaction() as conn:
            row = conn.execute(
                "SELECT * FROM sessions WHERE token_hash = ? LIMIT 1",
                (token_hash,),
            ).fetchone()
            return _row_to_session(row) if row else None

    def touch_session(self, session_id: int, new_expires_at: str) -> None:
        now = utc_now_iso()
        with self._db.transaction() as conn:
            conn.execute(
                "UPDATE sessions SET last_seen_at = ?, expires_at = ? WHERE id = ?",
                (now, new_expires_at, session_id),
            )

    def revoke_session(self, session_id: int) -> None:
        now = utc_now_iso()
        with self._db.transaction() as conn:
            conn.execute(
                "UPDATE sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
                (now, session_id),
            )

    def revoke_all_for_user(self, user_id: int) -> int:
        now = utc_now_iso()
        with self._db.transaction() as conn:
            cursor = conn.execute(
                "UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
                (now, user_id),
            )
            return int(cursor.rowcount)

    def count_active_for_user(self, user_id: int, now_iso: str) -> int:
        with self._db.transaction() as conn:
            row = conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM sessions
                WHERE user_id = ? AND revoked_at IS NULL AND expires_at > ?
                """,
                (user_id, now_iso),
            ).fetchone()
            return int(row["cnt"]) if row else 0


class SettingsRepository:
    """Data access layer for per-user settings."""

    def __init__(self, db: DatabaseManager) -> None:
        self._db = db

    def get_for_user(self, user_id: int) -> UserSettings | None:
        with self._db.transaction() as conn:
            row = conn.execute(
                "SELECT * FROM user_settings WHERE user_id = ? LIMIT 1",
                (user_id,),
            ).fetchone()
            return _row_to_settings(row) if row else None

    def upsert(self, settings: UserSettings) -> UserSettings:
        now = utc_now_iso()
        with self._db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO user_settings (
                    user_id, theme_mode, session_timeout_minutes,
                    max_failed_login_attempts, lockout_duration_minutes,
                    audit_logging_enabled, auto_lock_on_background, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(user_id) DO UPDATE SET
                    theme_mode = excluded.theme_mode,
                    session_timeout_minutes = excluded.session_timeout_minutes,
                    max_failed_login_attempts = excluded.max_failed_login_attempts,
                    lockout_duration_minutes = excluded.lockout_duration_minutes,
                    audit_logging_enabled = excluded.audit_logging_enabled,
                    auto_lock_on_background = excluded.auto_lock_on_background,
                    updated_at = excluded.updated_at
                """,
                (
                    settings.user_id,
                    settings.theme_mode,
                    settings.session_timeout_minutes,
                    settings.max_failed_login_attempts,
                    settings.lockout_duration_minutes,
                    int(settings.audit_logging_enabled),
                    int(settings.auto_lock_on_background),
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM user_settings WHERE user_id = ?",
                (settings.user_id,),
            ).fetchone()
            assert row is not None
            return _row_to_settings(row)


class AuditLogRepository:
    """Data access layer for append-only security audit logs."""

    def __init__(self, db: DatabaseManager) -> None:
        self._db = db

    def append(
        self,
        user_id: int | None,
        username_snapshot: str | None,
        event_type: str,
        severity: str,
        summary: str,
        metadata: dict[str, str] | None = None,
    ) -> AuditLogEntry:
        now = utc_now_iso()
        meta_json = json.dumps(metadata or {}, sort_keys=True)
        with self._db.transaction() as conn:
            cursor = conn.execute(
                """
                INSERT INTO audit_logs (
                    user_id, username_snapshot, event_type, severity, summary, metadata_json, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (user_id, username_snapshot, event_type, severity, summary, meta_json, now),
            )
            row = conn.execute(
                "SELECT * FROM audit_logs WHERE id = ?",
                (int(cursor.lastrowid),),
            ).fetchone()
            assert row is not None
            return _row_to_audit(row)

    def list_recent(
        self,
        user_id: int | None = None,
        limit: int = 25,
        severity: str | None = None,
    ) -> list[AuditLogEntry]:
        safe_limit = max(1, min(limit, 200))
        clauses: list[str] = []
        params: list[object] = []

        if user_id is not None:
            clauses.append("user_id = ?")
            params.append(user_id)
        if severity is not None:
            clauses.append("severity = ?")
            params.append(severity.upper())

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(safe_limit)

        with self._db.transaction() as conn:
            rows = conn.execute(
                f"""
                SELECT * FROM audit_logs
                {where_sql}
                ORDER BY id DESC
                LIMIT ?
                """,
                tuple(params),
            ).fetchall()
            return [_row_to_audit(row) for row in rows]

    def count_by_severity(self, user_id: int | None = None) -> dict[str, int]:
        counts = {"INFO": 0, "WARNING": 0, "CRITICAL": 0}
        with self._db.transaction() as conn:
            if user_id is not None:
                rows = conn.execute(
                    """
                    SELECT severity, COUNT(*) AS cnt FROM audit_logs
                    WHERE user_id = ?
                    GROUP BY severity
                    """,
                    (user_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT severity, COUNT(*) AS cnt FROM audit_logs GROUP BY severity"
                ).fetchall()
            for row in rows:
                key = str(row["severity"]).upper()
                counts[key] = counts.get(key, 0) + int(row["cnt"])
        return counts
