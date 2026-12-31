"""SQLite database layer for AI CyberShield."""

from backend.database.connection import DatabaseManager
from backend.database.models import (
    AuditLogEntry,
    SecurityPostureCheck,
    SessionRecord,
    User,
    UserSettings,
)
from backend.database.module_repository import ModuleDataRepository
from backend.database.repositories import (
    AuditLogRepository,
    SessionRepository,
    SettingsRepository,
    UserRepository,
)

__all__ = [
    "AuditLogEntry",
    "AuditLogRepository",
    "DatabaseManager",
    "ModuleDataRepository",
    "SecurityPostureCheck",
    "SessionRecord",
    "SessionRepository",
    "SettingsRepository",
    "User",
    "UserRepository",
    "UserSettings",
]
