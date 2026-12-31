"""Authentication service with Argon2id/scrypt hashing, lockout, and hashed token sessions."""

from __future__ import annotations

import hashlib
import platform
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from backend.authentication.password_hasher import PasswordHasher
from backend.authentication.validators import (
    validate_email,
    validate_full_name,
    validate_password,
    validate_username,
)
from backend.database.models import SessionRecord, User, UserSettings
from backend.database.repositories import SessionRepository, SettingsRepository, UserRepository
from backend.exceptions import (
    AccountLockedError,
    AuthenticationError,
    ValidationError,
)
from backend.services.audit_service import AuditService
from config.settings import AppConfig


def _hash_session_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _default_device_label() -> str:
    return f"{platform.system()} ({platform.machine() or 'unknown'})"[:64]


def _parse_iso(ts: str) -> datetime:
    parsed = datetime.fromisoformat(ts)
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed


@dataclass(frozen=True)
class AuthResult:
    """Returned after successful authentication or session restoration."""

    user: User
    session: SessionRecord
    raw_token: str
    settings: UserSettings


class AuthService:
    """Coordinates secure registration, login, lockout protection, sessions, and logout."""

    def __init__(
        self,
        config: AppConfig,
        users: UserRepository,
        sessions: SessionRepository,
        settings_repo: SettingsRepository,
        hasher: PasswordHasher,
        audit: AuditService,
    ) -> None:
        self._config = config
        self._users = users
        self._sessions = sessions
        self._settings_repo = settings_repo
        self._hasher = hasher
        self._audit = audit

    def register_user(
        self,
        username: str,
        email: str,
        full_name: str,
        password: str,
        confirm_password: str,
    ) -> AuthResult:
        clean_username = validate_username(username)
        clean_email = validate_email(email)
        clean_name = validate_full_name(full_name)
        if password != confirm_password:
            raise ValidationError("Passwords do not match.")
        validate_password(
            password,
            min_length=self._config.min_password_length,
            require_special=self._config.require_special_char,
        )

        hashed = self._hasher.hash_password(password)
        defaults = UserSettings(
            user_id=0,
            theme_mode=self._config.default_theme_mode,
            session_timeout_minutes=self._config.session_timeout_minutes,
            max_failed_login_attempts=self._config.max_failed_login_attempts,
            lockout_duration_minutes=self._config.lockout_duration_minutes,
            audit_logging_enabled=self._config.audit_logging_enabled,
            auto_lock_on_background=True,
        )
        user = self._users.create_user(
            username=clean_username,
            email=clean_email,
            full_name=clean_name,
            password_hash=hashed.encoded_hash,
            password_algo=hashed.algorithm,
            default_settings=defaults,
        )
        stored_settings = self._settings_repo.get_for_user(user.id) or UserSettings(user_id=user.id)
        session, raw_token = self._issue_session(user, stored_settings.session_timeout_minutes)
        self._audit.log(
            event_type="AUTH_REGISTER",
            severity="INFO",
            summary=f"Created local account '{user.username}'.",
            user_id=user.id,
            username_snapshot=user.username,
            metadata={"hash_algo": hashed.algorithm},
            enabled=stored_settings.audit_logging_enabled,
        )
        return AuthResult(user=user, session=session, raw_token=raw_token, settings=stored_settings)

    def login(self, identifier: str, password: str, device_label: str | None = None) -> AuthResult:
        clean_id = identifier.strip()
        if not clean_id or not password:
            raise ValidationError("Please enter both your username/email and password.")

        record = self._users.get_auth_record_by_identifier(clean_id)
        if record is None or not record.user.is_active:
            # Perform dummy scrypt/argon work to reduce username enumeration timing signal.
            self._hasher.verify_password(password, self._hasher.hash_password("dummy-timing-check!").encoded_hash)
            self._audit.log(
                event_type="AUTH_LOGIN_FAILED",
                severity="WARNING",
                summary="Failed login attempt for unknown or inactive account.",
                user_id=None,
                username_snapshot=clean_id[:32],
                enabled=self._config.audit_logging_enabled,
            )
            raise AuthenticationError("Invalid credentials. Please check your details and try again.")

        user = record.user
        settings = self._settings_repo.get_for_user(user.id) or UserSettings(
            user_id=user.id,
            session_timeout_minutes=self._config.session_timeout_minutes,
            max_failed_login_attempts=self._config.max_failed_login_attempts,
            lockout_duration_minutes=self._config.lockout_duration_minutes,
            audit_logging_enabled=self._config.audit_logging_enabled,
        )

        now = datetime.now(timezone.utc)
        if user.locked_until:
            locked_until = _parse_iso(user.locked_until)
            if locked_until > now:
                remaining = int((locked_until - now).total_seconds()) + 1
                self._audit.log(
                    event_type="AUTH_LOGIN_BLOCKED_LOCKOUT",
                    severity="WARNING",
                    summary=f"Login blocked while account '{user.username}' is temporarily locked.",
                    user_id=user.id,
                    username_snapshot=user.username,
                    metadata={"remaining_seconds": str(remaining)},
                    enabled=settings.audit_logging_enabled,
                )
                minutes = max(1, (remaining + 59) // 60)
                raise AccountLockedError(
                    f"Account is temporarily locked after repeated failed attempts. Try again in {minutes} min.",
                    remaining_seconds=remaining,
                )

        if not self._hasher.verify_password(password, record.password_hash):
            attempts = user.failed_attempts + 1
            locked_until_iso: str | None = None
            severity = "WARNING"
            summary = f"Failed login attempt {attempts}/{settings.max_failed_login_attempts}."
            if attempts >= settings.max_failed_login_attempts:
                locked_dt = now + timedelta(minutes=settings.lockout_duration_minutes)
                locked_until_iso = locked_dt.isoformat()
                severity = "CRITICAL"
                summary = (
                    f"Account locked for {settings.lockout_duration_minutes} minutes "
                    f"after {attempts} failed login attempts."
                )

            self._users.record_failed_login(user.id, attempts, locked_until_iso)
            self._audit.log(
                event_type="AUTH_ACCOUNT_LOCKED" if locked_until_iso else "AUTH_LOGIN_FAILED",
                severity=severity,
                summary=summary,
                user_id=user.id,
                username_snapshot=user.username,
                metadata={"failed_attempts": str(attempts)},
                enabled=settings.audit_logging_enabled,
            )
            if locked_until_iso:
                raise AccountLockedError(
                    f"Too many failed attempts. Account locked for {settings.lockout_duration_minutes} minutes.",
                    remaining_seconds=settings.lockout_duration_minutes * 60,
                )
            raise AuthenticationError("Invalid credentials. Please check your details and try again.")

        upgraded_hash: str | None = None
        upgraded_algo: str | None = None
        if self._hasher.needs_rehash(record.password_hash):
            rehashed = self._hasher.hash_password(password)
            upgraded_hash = rehashed.encoded_hash
            upgraded_algo = rehashed.algorithm

        self._users.record_successful_login(
            user.id,
            new_password_hash=upgraded_hash,
            new_password_algo=upgraded_algo,
        )
        refreshed_user = self._users.get_by_id(user.id) or user
        session, raw_token = self._issue_session(
            refreshed_user,
            settings.session_timeout_minutes,
            device_label=device_label,
        )
        self._audit.log(
            event_type="AUTH_LOGIN_SUCCESS",
            severity="INFO",
            summary=f"Signed in as '{refreshed_user.username}'.",
            user_id=refreshed_user.id,
            username_snapshot=refreshed_user.username,
            metadata={"rehashed": str(upgraded_hash is not None)},
            enabled=settings.audit_logging_enabled,
        )
        return AuthResult(
            user=refreshed_user,
            session=session,
            raw_token=raw_token,
            settings=settings,
        )

    def validate_session(self, raw_token: str | None, extend: bool = True) -> AuthResult:
        if not raw_token:
            raise AuthenticationError("Please sign in to access this screen.")

        token_hash = _hash_session_token(raw_token)
        session = self._sessions.get_by_token_hash(token_hash)
        if session is None or session.revoked_at is not None:
            raise AuthenticationError("Your session is no longer valid. Please sign in again.")

        now = datetime.now(timezone.utc)
        if _parse_iso(session.expires_at) <= now:
            self._sessions.revoke_session(session.id)
            raise AuthenticationError("Your session has expired. Please sign in again.")

        user = self._users.get_by_id(session.user_id)
        if user is None or not user.is_active:
            self._sessions.revoke_session(session.id)
            raise AuthenticationError("Account is unavailable. Please sign in again.")

        settings = self._settings_repo.get_for_user(user.id) or UserSettings(user_id=user.id)
        if extend:
            new_expiry = (now + timedelta(minutes=settings.session_timeout_minutes)).isoformat()
            self._sessions.touch_session(session.id, new_expiry)
            session = self._sessions.get_by_token_hash(token_hash) or session

        return AuthResult(user=user, session=session, raw_token=raw_token, settings=settings)

    def logout(self, raw_token: str | None) -> None:
        if not raw_token:
            return
        token_hash = _hash_session_token(raw_token)
        session = self._sessions.get_by_token_hash(token_hash)
        if session is None:
            return
        self._sessions.revoke_session(session.id)
        user = self._users.get_by_id(session.user_id)
        settings = self._settings_repo.get_for_user(session.user_id)
        self._audit.log(
            event_type="AUTH_LOGOUT",
            severity="INFO",
            summary="Signed out and revoked current session token.",
            user_id=session.user_id,
            username_snapshot=user.username if user else None,
            enabled=settings.audit_logging_enabled if settings else True,
        )

    def change_password(
        self,
        raw_token: str,
        current_password: str,
        new_password: str,
        confirm_new_password: str,
    ) -> User:
        auth = self.validate_session(raw_token, extend=True)
        record = self._users.get_auth_record_by_id(auth.user.id)
        if record is None:
            raise AuthenticationError("Account not found.")
        if not self._hasher.verify_password(current_password, record.password_hash):
            self._audit.log(
                event_type="AUTH_PASSWORD_CHANGE_FAILED",
                severity="WARNING",
                summary="Password change rejected due to incorrect current password.",
                user_id=auth.user.id,
                username_snapshot=auth.user.username,
                enabled=auth.settings.audit_logging_enabled,
            )
            raise AuthenticationError("Current password is incorrect.")
        if new_password != confirm_new_password:
            raise ValidationError("New passwords do not match.")
        if new_password == current_password:
            raise ValidationError("New password must be different from your current password.")
        validate_password(
            new_password,
            min_length=self._config.min_password_length,
            require_special=self._config.require_special_char,
        )

        hashed = self._hasher.hash_password(new_password)
        self._users.update_password(auth.user.id, hashed.encoded_hash, hashed.algorithm)
        revoked_count = self._sessions.revoke_all_for_user(auth.user.id)
        # Caller can re-authenticate or use a fresh session; here we keep security strict.
        self._audit.log(
            event_type="AUTH_PASSWORD_CHANGED",
            severity="INFO",
            summary=f"Password updated and {revoked_count} active session(s) revoked.",
            user_id=auth.user.id,
            username_snapshot=auth.user.username,
            metadata={"hash_algo": hashed.algorithm},
            enabled=auth.settings.audit_logging_enabled,
        )
        return self._users.get_by_id(auth.user.id) or auth.user

    def _issue_session(
        self,
        user: User,
        timeout_minutes: int,
        device_label: str | None = None,
    ) -> tuple[SessionRecord, str]:
        raw_token = secrets.token_urlsafe(32)
        token_hash = _hash_session_token(raw_token)
        expires_at = (datetime.now(timezone.utc) + timedelta(minutes=timeout_minutes)).isoformat()
        session = self._sessions.create_session(
            user_id=user.id,
            token_hash=token_hash,
            device_label=device_label or _default_device_label(),
            expires_at=expires_at,
        )
        return session, raw_token
