"""Privacy auditing service integrating data inventory and Android permission analysis."""

from __future__ import annotations

from backend.database.module_repository import ModuleDataRepository
from privacy.data_inventory import build_inventory_entry


class PrivacyAuditor:
    """Maintains user personal data inventory and audits permission exposure."""

    def __init__(self, repo: ModuleDataRepository) -> None:
        self._repo = repo

    def add_and_audit(
        self,
        user_id: int,
        data_category: str,
        service_or_app: str,
        sensitivity: str,
        raw_permissions: list[str] | str,
    ) -> dict[str, object]:
        entry = build_inventory_entry(
            data_category=data_category,
            service_or_app=service_or_app,
            sensitivity=sensitivity,
            raw_permissions=raw_permissions,
        )
        self._repo.save_privacy_item(
            user_id=user_id,
            data_category=str(entry["data_category"]),
            service_or_app=str(entry["service_or_app"]),
            sensitivity=str(entry["sensitivity"]),
            permissions=list(entry["permissions"]),  # type: ignore[arg-type]
            risk_score=int(entry["risk_score"]),  # type: ignore[arg-type]
            risk_level=str(entry["risk_level"]),
            recommendation=str(entry["recommendation"]),
        )
        return entry

    def list_items(self, user_id: int) -> list[dict[str, object]]:
        return self._repo.list_privacy_items(user_id)

    def overall_privacy_score(self, user_id: int) -> int:
        items = self._repo.list_privacy_items(user_id)
        if not items:
            return 100
        avg_risk = sum(int(item["risk_score"]) for item in items) / len(items)
        return max(0, min(100, round(100 - avg_risk)))
