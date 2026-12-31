"""Dashboard aggregation service backed exclusively by real SQLite state across all 8 modules."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

from backend.authentication.password_hasher import PasswordHasher
from backend.database.connection import DatabaseManager
from backend.database.models import AuditLogEntry, SecurityPostureCheck, User, UserSettings
from backend.database.module_repository import ModuleDataRepository
from backend.database.repositories import SessionRepository
from backend.services.audit_service import AuditService


@dataclass(frozen=True)
class ModuleStatus:
    """Status descriptor for AI CyberShield modules."""

    route_id: str
    title: str
    phase: int
    status: str  # "Active"
    summary: str
    platform_note: str


@dataclass(frozen=True)
class DashboardSnapshot:
    """Real cross-module dashboard state derived from SQLite."""

    user: User
    settings: UserSettings
    active_sessions: int
    audit_counts: dict[str, int]
    module_counts: dict[str, int]
    recent_events: tuple[AuditLogEntry, ...]
    posture_score: int
    posture_checks: tuple[SecurityPostureCheck, ...]
    modules: tuple[ModuleStatus, ...]
    schema_version: int
    journal_mode: str
    hash_algorithm: str


MODULE_CATALOG: tuple[ModuleStatus, ...] = (
    ModuleStatus("dashboard", "Core Dashboard", 1, "Active", "Live posture, sessions, audit logs & module counts.", "Android, Windows & Linux"),
    ModuleStatus("network", "Network Security", 2, "Active", "Authorized lab TCP check, ARP/local info & Nmap import.", "Raw sniffing restricted on Android"),
    ModuleStatus("threats", "AI Threat Engine", 3, "Active", "Hybrid log rules, anomaly bursts & explainable risk scores.", "Runs offline on all platforms"),
    ModuleStatus("vulnerabilities", "Vulnerability Scan", 3, "Active", "CVE version correlation, config audit & Python code review.", "Passive authorized checks only"),
    ModuleStatus("phishing", "Phishing Detector", 3, "Active", "URL structure, entropy, homograph & scam-text classifier.", "Offline feature analysis"),
    ModuleStatus("privacy", "Privacy & Vault", 4, "Active", "Data inventory, permission risk scorer & encrypted vault.", "Respects Android sandbox"),
    ModuleStatus("investigator", "Attack Investigator", 4, "Active", "Log parser, IOC extraction, IP scope & incident timeline.", "IP != personal identity"),
    ModuleStatus("assistant", "Private AI Assistant", 5, "Active", "Prompt-injection shield, offline KB & optional local LLM.", "llama-cpp-python optional"),
    ModuleStatus("ops", "Reports & Automation", 5, "Active", "PDF/JSON/TXT reports, scheduled checks & confirmed alerts.", "Zero-dep PDF 1.4 fallback"),
    ModuleStatus("settings", "Security & Settings", 1, "Active", "Theme, timeout, lockout policy, password update & logout.", "Android, Windows & Linux"),
)


class DashboardService:
    """Computes real dashboard metrics with zero fabricated threat data."""

    def __init__(
        self,
        db: DatabaseManager,
        sessions: SessionRepository,
        audit: AuditService,
        hasher: PasswordHasher,
        module_repo: ModuleDataRepository,
    ) -> None:
        self._db = db
        self._sessions = sessions
        self._audit = audit
        self._hasher = hasher
        self._module_repo = module_repo

    def build_snapshot(self, user: User, settings: UserSettings) -> DashboardSnapshot:
        now_iso = datetime.now(timezone.utc).isoformat()
        active_sessions = self._sessions.count_active_for_user(user.id, now_iso)
        audit_counts = self._audit.get_severity_counts(user.id)
        module_counts = self._module_repo.count_summary(user.id)
        recent_events = tuple(self._audit.get_recent_for_user(user.id, limit=12))
        journal_mode = self._db.get_journal_mode()
        schema_version = self._db.get_schema_version()

        checks = self._evaluate_posture(user, settings, journal_mode)
        pass_points = sum(1 for item in checks if item.status == "pass")
        posture_score = round((pass_points / max(1, len(checks))) * 100)

        return DashboardSnapshot(
            user=user,
            settings=settings,
            active_sessions=active_sessions,
            audit_counts=audit_counts,
            module_counts=module_counts,
            recent_events=recent_events,
            posture_score=posture_score,
            posture_checks=tuple(checks),
            modules=MODULE_CATALOG,
            schema_version=schema_version,
            journal_mode=journal_mode,
            hash_algorithm=self._hasher.active_algorithm,
        )

    def _evaluate_posture(
        self,
        user: User,
        settings: UserSettings,
        journal_mode: str,
    ) -> list[SecurityPostureCheck]:
        is_strong_algo = user.password_algo in {
            PasswordHasher.ALGO_ARGON2ID,
            PasswordHasher.ALGO_SCRYPT,
        }
        timeout_tight = settings.session_timeout_minutes <= 60
        lockout_strict = settings.max_failed_login_attempts <= 5
        wal_enabled = journal_mode == "WAL" or str(self._db.db_path) == ":memory:"

        return [
            SecurityPostureCheck(
                key="password_hashing",
                title="Password Hashing",
                status="pass" if is_strong_algo else "warn",
                detail=f"Account hash stored with {user.password_algo}.",
            ),
            SecurityPostureCheck(
                key="audit_logging",
                title="Security Audit Log",
                status="pass" if settings.audit_logging_enabled else "warn",
                detail="Auth and security events are logged without secrets."
                if settings.audit_logging_enabled
                else "Audit logging is currently paused in Settings.",
            ),
            SecurityPostureCheck(
                key="lockout_policy",
                title="Brute-Force Lockout",
                status="pass" if lockout_strict else "warn",
                detail=f"Locks for {settings.lockout_duration_minutes}m after {settings.max_failed_login_attempts} failed attempts.",
            ),
            SecurityPostureCheck(
                key="session_timeout",
                title="Session Timeout",
                status="pass" if timeout_tight else "warn",
                detail=f"Inactive sessions expire after {settings.session_timeout_minutes} minutes.",
            ),
            SecurityPostureCheck(
                key="sqlite_durability",
                title="SQLite Integrity",
                status="pass" if wal_enabled else "info",
                detail=f"Foreign keys enabled; journal mode: {journal_mode}.",
            ),
        ]
