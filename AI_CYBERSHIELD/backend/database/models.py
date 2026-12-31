"""Typed domain dataclasses for AI CyberShield Phase 1 persistence."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class User:
    """User account record (password_hash is kept internal to authentication)."""

    id: int
    username: str
    email: str
    full_name: str
    role: str
    failed_attempts: int
    locked_until: str | None
    is_active: bool
    created_at: str
    updated_at: str
    last_login_at: str | None
    password_algo: str


@dataclass(frozen=True)
class UserAuthRecord:
    """Internal authentication record including password hash for verification only."""

    user: User
    password_hash: str


@dataclass(frozen=True)
class SessionRecord:
    """Authenticated session metadata (raw token is never stored in SQLite)."""

    id: int
    user_id: int
    device_label: str
    created_at: str
    expires_at: str
    revoked_at: str | None
    last_seen_at: str


@dataclass(frozen=True)
class UserSettings:
    """Per-user application security and interface preferences."""

    user_id: int
    theme_mode: str = "dark"
    session_timeout_minutes: int = 30
    max_failed_login_attempts: int = 5
    lockout_duration_minutes: int = 15
    audit_logging_enabled: bool = True
    auto_lock_on_background: bool = True
    updated_at: str = ""


@dataclass(frozen=True)
class AuditLogEntry:
    """Immutable audit log record for security-relevant user and system events."""

    id: int
    user_id: int | None
    username_snapshot: str | None
    event_type: str
    severity: str
    summary: str
    metadata: dict[str, str] = field(default_factory=dict)
    created_at: str = ""


@dataclass(frozen=True)
class SecurityPostureCheck:
    """Transparent local security posture item displayed on the dashboard."""

    key: str
    title: str
    status: str  # "pass", "warn", "info"
    detail: str
