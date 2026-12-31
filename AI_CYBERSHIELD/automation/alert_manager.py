"""Alert management requiring explicit user confirmation for sensitive actions."""

from __future__ import annotations

from backend.database.module_repository import ModuleDataRepository
from backend.exceptions import ValidationError


class AlertManager:
    """Manages open, acknowledged, and resolved security alerts with approval gating."""

    def __init__(self, repo: ModuleDataRepository) -> None:
        self._repo = repo

    def raise_alert(
        self,
        user_id: int,
        severity: str,
        title: str,
        detail: str,
        job_id: int | None = None,
        requires_confirmation: bool = False,
    ) -> int:
        sev = severity.upper()
        if sev not in {"INFO", "WARNING", "HIGH", "CRITICAL"}:
            sev = "WARNING"
        return self._repo.create_alert(
            user_id=user_id,
            severity=sev,
            title=title,
            detail=detail,
            job_id=job_id,
            requires_confirmation=requires_confirmation,
        )

    def acknowledge(self, user_id: int, alert_id: int) -> None:
        self._repo.update_alert_status(alert_id=alert_id, user_id=user_id, status="acknowledged", confirmed=False)

    def resolve_with_confirmation(self, user_id: int, alert_id: int, user_confirmed: bool) -> None:
        if not user_confirmed:
            raise ValidationError("Explicit user confirmation is required before completing this security action.")
        self._repo.update_alert_status(alert_id=alert_id, user_id=user_id, status="resolved", confirmed=True)

    def list_alerts(self, user_id: int, limit: int = 50) -> list[dict[str, object]]:
        return self._repo.list_alerts(user_id=user_id, limit=limit)
