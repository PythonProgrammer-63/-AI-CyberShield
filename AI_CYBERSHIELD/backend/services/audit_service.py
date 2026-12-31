"""Sanitized audit logging service preventing accidental secret leakage."""

from __future__ import annotations

import logging

from backend.database.models import AuditLogEntry
from backend.database.repositories import AuditLogRepository

logger = logging.getLogger(__name__)

_SENSITIVE_KEY_TOKENS = ("password", "secret", "token", "hash", "api_key", "credential")
_ALLOWED_SEVERITIES = {"INFO", "WARNING", "CRITICAL"}


def sanitize_metadata(metadata: dict[str, str] | None) -> dict[str, str]:
    """Strip sensitive keys and bound value lengths before persisting audit entries."""
    if not metadata:
        return {}
    clean: dict[str, str] = {}
    for key, value in metadata.items():
        key_str = str(key).strip()[:48]
        if any(token in key_str.lower() for token in _SENSITIVE_KEY_TOKENS):
            clean[key_str] = "[REDACTED]"
        else:
            clean[key_str] = str(value).replace("\n", " ").strip()[:160]
    return clean


class AuditService:
    """Writes sanitized security audit events to SQLite."""

    def __init__(self, repo: AuditLogRepository) -> None:
        self._repo = repo

    def log(
        self,
        event_type: str,
        severity: str,
        summary: str,
        user_id: int | None = None,
        username_snapshot: str | None = None,
        metadata: dict[str, str] | None = None,
        enabled: bool = True,
    ) -> AuditLogEntry | None:
        if not enabled:
            return None
        safe_severity = severity.upper()
        if safe_severity not in _ALLOWED_SEVERITIES:
            safe_severity = "INFO"
        safe_summary = summary.replace("\n", " ").strip()[:240]
        entry = self._repo.append(
            user_id=user_id,
            username_snapshot=username_snapshot[:32] if username_snapshot else None,
            event_type=event_type.strip().upper()[:64],
            severity=safe_severity,
            summary=safe_summary,
            metadata=sanitize_metadata(metadata),
        )
        logger.info("AUDIT [%s] %s: %s", safe_severity, entry.event_type, safe_summary)
        return entry

    def get_recent_for_user(
        self,
        user_id: int,
        limit: int = 20,
        severity: str | None = None,
    ) -> list[AuditLogEntry]:
        return self._repo.list_recent(user_id=user_id, limit=limit, severity=severity)

    def get_severity_counts(self, user_id: int) -> dict[str, int]:
        return self._repo.count_by_severity(user_id=user_id)
