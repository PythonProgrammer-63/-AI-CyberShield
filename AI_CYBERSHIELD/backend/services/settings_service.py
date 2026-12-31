"""Settings management service with strict validation and audit logging."""

from __future__ import annotations

from backend.authentication.validators import validate_settings_values
from backend.database.models import User, UserSettings
from backend.database.repositories import SettingsRepository
from backend.services.audit_service import AuditService


class SettingsService:
    """Reads and updates per-user Phase 1 security and UI settings."""

    def __init__(self, repo: SettingsRepository, audit: AuditService) -> None:
        self._repo = repo
        self._audit = audit

    def get_settings(self, user_id: int) -> UserSettings:
        existing = self._repo.get_for_user(user_id)
        if existing is not None:
            return existing
        return self._repo.upsert(UserSettings(user_id=user_id))

    def update_settings(
        self,
        user: User,
        theme_mode: str,
        session_timeout_minutes: int,
        max_failed_login_attempts: int,
        lockout_duration_minutes: int,
        audit_logging_enabled: bool,
        auto_lock_on_background: bool,
    ) -> UserSettings:
        clean_theme, timeout, max_attempts, lockout_min = validate_settings_values(
            theme_mode=theme_mode,
            session_timeout_minutes=session_timeout_minutes,
            max_failed_login_attempts=max_failed_login_attempts,
            lockout_duration_minutes=lockout_duration_minutes,
        )
        updated = self._repo.upsert(
            UserSettings(
                user_id=user.id,
                theme_mode=clean_theme,
                session_timeout_minutes=timeout,
                max_failed_login_attempts=max_attempts,
                lockout_duration_minutes=lockout_min,
                audit_logging_enabled=bool(audit_logging_enabled),
                auto_lock_on_background=bool(auto_lock_on_background),
            )
        )
        self._audit.log(
            event_type="SETTINGS_UPDATED",
            severity="INFO",
            summary="Updated local security and interface preferences.",
            user_id=user.id,
            username_snapshot=user.username,
            metadata={
                "theme_mode": clean_theme,
                "session_timeout_min": str(timeout),
                "max_failed_attempts": str(max_attempts),
                "audit_enabled": str(bool(audit_logging_enabled)),
            },
            enabled=True,  # Always record settings changes, including disabling audit logs.
        )
        return updated
