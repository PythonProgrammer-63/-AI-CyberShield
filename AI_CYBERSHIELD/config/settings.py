"""Secure, environment-overridable configuration for AI CyberShield (Full App)."""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from pathlib import Path


def _env_int(name: str, default: int, minimum: int, maximum: int) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw.strip())
    except ValueError:
        return default
    return max(minimum, min(maximum, value))


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _default_data_dir() -> Path:
    """Select an OS-appropriate writable data directory without hardcoding secrets."""
    override = os.getenv("CYBERSHIELD_DATA_DIR")
    if override:
        return Path(override).expanduser().resolve()

    if "ANDROID_ARGUMENT" in os.environ or "ANDROID_PRIVATE" in os.environ:
        android_root = os.getenv("ANDROID_PRIVATE")
        if android_root:
            return Path(android_root) / "ai_cybershield"

    if sys.platform == "win32":
        local_app_data = os.getenv("LOCALAPPDATA")
        if local_app_data:
            return Path(local_app_data) / "AI_CyberShield"

    project_root = Path(__file__).resolve().parent.parent
    return project_root / "database"


@dataclass(frozen=True)
class AppConfig:
    """Immutable runtime configuration for AI CyberShield."""

    app_name: str = "AI CyberShield"
    app_version: str = "1.0.0"
    phase: int = 6
    db_path: Path = Path("database/cybershield.db")
    log_file_path: Path = Path("database/cybershield.log")
    reports_dir: Path = Path("reports")
    session_timeout_minutes: int = 30
    max_failed_login_attempts: int = 5
    lockout_duration_minutes: int = 15
    min_password_length: int = 10
    default_theme_mode: str = "dark"
    audit_logging_enabled: bool = True
    require_special_char: bool = True
    scrypt_n: int = 2**14
    scrypt_r: int = 8
    scrypt_p: int = 1
    api_rate_limit_per_min: int = 60
    local_llm_model_path: str = ""
    optional_cloud_ai_enabled: bool = False

    def ensure_directories(self) -> None:
        """Create required writable directories if they do not exist."""
        if str(self.db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.log_file_path.parent.mkdir(parents=True, exist_ok=True)
        self.reports_dir.mkdir(parents=True, exist_ok=True)


def load_config(db_path_override: Path | str | None = None) -> AppConfig:
    """Build AppConfig from environment variables with strict numeric bounds."""
    data_dir = _default_data_dir()
    project_root = Path(__file__).resolve().parent.parent
    resolved_db = (
        Path(db_path_override)
        if db_path_override is not None and str(db_path_override) != ":memory:"
        else (Path(":memory:") if str(db_path_override) == ":memory:" else data_dir / "cybershield.db")
    )
    reports_override = os.getenv("CYBERSHIELD_REPORTS_DIR")
    reports_dir = Path(reports_override).expanduser().resolve() if reports_override else (project_root / "reports")

    theme_env = os.getenv("CYBERSHIELD_THEME", "dark").strip().lower()
    if theme_env not in {"dark", "oled"}:
        theme_env = "dark"

    return AppConfig(
        db_path=resolved_db,
        log_file_path=data_dir / "cybershield.log",
        reports_dir=reports_dir,
        session_timeout_minutes=_env_int("CYBERSHIELD_SESSION_TIMEOUT_MIN", 30, 5, 1440),
        max_failed_login_attempts=_env_int("CYBERSHIELD_MAX_FAILED_LOGINS", 5, 3, 20),
        lockout_duration_minutes=_env_int("CYBERSHIELD_LOCKOUT_MINUTES", 15, 1, 240),
        min_password_length=_env_int("CYBERSHIELD_MIN_PASSWORD_LEN", 10, 8, 64),
        default_theme_mode=theme_env,
        audit_logging_enabled=_env_bool("CYBERSHIELD_AUDIT_ENABLED", True),
        require_special_char=_env_bool("CYBERSHIELD_REQUIRE_SPECIAL_CHAR", True),
        api_rate_limit_per_min=_env_int("CYBERSHIELD_API_RATE_LIMIT", 60, 10, 600),
        local_llm_model_path=os.getenv("CYBERSHIELD_LLM_PATH", "").strip(),
        optional_cloud_ai_enabled=_env_bool("CYBERSHIELD_CLOUD_AI_ENABLED", False),
    )
