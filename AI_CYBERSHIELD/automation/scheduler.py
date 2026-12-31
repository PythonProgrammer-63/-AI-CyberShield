"""Deterministic security check scheduler with approval-based operational alerts."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from automation.alert_manager import AlertManager
from backend.database.module_repository import ModuleDataRepository
from backend.exceptions import ValidationError

ALLOWED_CHECK_TYPES = frozenset(
    {
        "posture_review",
        "vulnerability_summary",
        "privacy_exposure_check",
        "open_ports_review",
    }
)


class SecurityScheduler:
    """Schedules and executes non-destructive security review jobs."""

    def __init__(self, repo: ModuleDataRepository, alerts: AlertManager) -> None:
        self._repo = repo
        self._alerts = alerts

    def add_job(
        self,
        user_id: int,
        name: str,
        check_type: str,
        interval_minutes: int = 60,
        requires_approval: bool = True,
    ) -> int:
        clean_name = name.strip()
        if not clean_name:
            raise ValidationError("Job name cannot be empty.")
        clean_type = check_type.strip().lower()
        if clean_type not in ALLOWED_CHECK_TYPES:
            raise ValidationError(f"Unsupported check type '{check_type}'.")
        if not (5 <= int(interval_minutes) <= 10080):
            raise ValidationError("Interval must be between 5 and 10080 minutes.")
        next_run = (datetime.now(timezone.utc) + timedelta(minutes=int(interval_minutes))).isoformat()
        return self._repo.create_job(
            user_id=user_id,
            name=clean_name,
            check_type=clean_type,
            interval_minutes=int(interval_minutes),
            requires_approval=requires_approval,
            next_run_at=next_run,
        )

    def run_job_now(self, user_id: int, job: dict[str, object]) -> int | None:
        """Execute a safe read-only correlation check and raise an alert if action is needed."""
        now = datetime.now(timezone.utc)
        next_run = (now + timedelta(minutes=int(job["interval_minutes"]))).isoformat()
        self._repo.mark_job_run(int(job["id"]), user_id, now.isoformat(), next_run)

        counts = self._repo.count_summary(user_id)
        check_type = str(job["check_type"])
        requires_approval = bool(job["requires_approval"])

        if check_type == "vulnerability_summary" and counts["vulnerabilities"] > 0:
            return self._alerts.raise_alert(
                user_id=user_id,
                job_id=int(job["id"]),
                severity="HIGH",
                title=f"Scheduled review: {counts['vulnerabilities']} vulnerability finding(s)",
                detail="Review open CVE/code findings and confirm remediation tracking.",
                requires_confirmation=requires_approval,
            )
        if check_type == "privacy_exposure_check" and counts["privacy_items"] > 0:
            return self._alerts.raise_alert(
                user_id=user_id,
                job_id=int(job["id"]),
                severity="WARNING",
                title=f"Scheduled review: {counts['privacy_items']} privacy inventory item(s)",
                detail="Inspect flagged app permissions and revoke unnecessary access.",
                requires_confirmation=requires_approval,
            )
        if check_type == "open_ports_review" and counts["hosts"] > 0:
            return self._alerts.raise_alert(
                user_id=user_id,
                job_id=int(job["id"]),
                severity="INFO",
                title=f"Scheduled review: {counts['hosts']} inventoried host(s)",
                detail="Verify authorized host ports and close legacy plaintext services.",
                requires_confirmation=requires_approval,
            )
        return self._alerts.raise_alert(
            user_id=user_id,
            job_id=int(job["id"]),
            severity="INFO",
            title=f"Check completed: {job['name']}",
            detail="Automated non-destructive review finished with no urgent findings.",
            requires_confirmation=False,
        )

    def run_due_jobs(self, user_id: int) -> list[int]:
        now = datetime.now(timezone.utc)
        raised: list[int] = []
        for job in self._repo.list_jobs(user_id):
            if not job.get("enabled"):
                continue
            next_ts = str(job.get("next_run_at") or "")
            if not next_ts:
                continue
            try:
                due = datetime.fromisoformat(next_ts)
                if due.tzinfo is None:
                    due = due.replace(tzinfo=timezone.utc)
            except ValueError:
                continue
            if due <= now:
                aid = self.run_job_now(user_id, job)
                if aid is not None:
                    raised.append(aid)
        return raised

    def list_jobs(self, user_id: int) -> list[dict[str, object]]:
        return self._repo.list_jobs(user_id)

    def set_enabled(self, user_id: int, job_id: int, enabled: bool) -> None:
        self._repo.toggle_job(job_id, user_id, enabled)
