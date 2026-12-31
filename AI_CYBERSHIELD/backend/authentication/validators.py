"""Strict input validation helpers for authentication and user settings."""

from __future__ import annotations

import re
from dataclasses import dataclass

from backend.exceptions import ValidationError

_USERNAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{2,31}$")
_EMAIL_RE = re.compile(r"^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,63}$")
_SPECIAL_CHAR_RE = re.compile(r"[^a-zA-Z0-9\s]")

_COMMON_WEAK_PASSWORDS = frozenset(
    {
        "password",
        "password123",
        "1234567890",
        "qwertyuiop",
        "letmein123",
        "admin12345",
        "cybershield",
        "changeme123",
    }
)


@dataclass(frozen=True)
class PasswordStrength:
    """Password quality evaluation used by registration and password-change UIs."""

    score: int  # 0..100
    label: str  # "Weak", "Fair", "Good", "Strong"
    checks: dict[str, bool]
    feedback: tuple[str, ...]


def validate_username(username: str) -> str:
    cleaned = username.strip()
    if not _USERNAME_RE.match(cleaned):
        raise ValidationError(
            "Username must be 3-32 characters and start with a letter or number "
            "(letters, numbers, '.', '_', '-' allowed)."
        )
    return cleaned


def validate_email(email: str) -> str:
    cleaned = email.strip().lower()
    if len(cleaned) > 254 or not _EMAIL_RE.match(cleaned):
        raise ValidationError("Please enter a valid email address.")
    return cleaned


def validate_full_name(full_name: str) -> str:
    if any(ord(ch) < 32 for ch in full_name):
        raise ValidationError("Full name contains unsupported control characters.")
    cleaned = " ".join(full_name.strip().split())
    if len(cleaned) < 2 or len(cleaned) > 80:
        raise ValidationError("Full name must be between 2 and 80 characters.")
    return cleaned


def evaluate_password_strength(
    password: str,
    min_length: int = 10,
    require_special: bool = True,
) -> PasswordStrength:
    """Evaluate password strength transparently without leaking the input."""
    checks = {
        "length": len(password) >= min_length,
        "uppercase": any(ch.isupper() for ch in password),
        "lowercase": any(ch.islower() for ch in password),
        "digit": any(ch.isdigit() for ch in password),
        "special": bool(_SPECIAL_CHAR_RE.search(password)) if require_special else True,
        "not_common": password.strip().lower() not in _COMMON_WEAK_PASSWORDS,
    }

    score = 0
    if checks["length"]:
        score += 30
    if len(password) >= min_length + 4:
        score += 10
    if checks["uppercase"]:
        score += 15
    if checks["lowercase"]:
        score += 15
    if checks["digit"]:
        score += 15
    if _SPECIAL_CHAR_RE.search(password):
        score += 15
    if not checks["not_common"]:
        score = min(score, 20)

    score = max(0, min(100, score))
    if score >= 85 and all(checks.values()):
        label = "Strong"
    elif score >= 65:
        label = "Good"
    elif score >= 40:
        label = "Fair"
    else:
        label = "Weak"

    feedback: list[str] = []
    if not checks["length"]:
        feedback.append(f"Use at least {min_length} characters.")
    if not checks["uppercase"]:
        feedback.append("Add an uppercase letter.")
    if not checks["lowercase"]:
        feedback.append("Add a lowercase letter.")
    if not checks["digit"]:
        feedback.append("Add a number.")
    if require_special and not checks["special"]:
        feedback.append("Add a symbol (e.g. !@#$%).")
    if not checks["not_common"]:
        feedback.append("Avoid commonly guessed passwords.")

    return PasswordStrength(score=score, label=label, checks=checks, feedback=tuple(feedback))


def validate_password(
    password: str,
    min_length: int = 10,
    require_special: bool = True,
) -> str:
    if len(password) > 128:
        raise ValidationError("Password must be 128 characters or fewer.")
    strength = evaluate_password_strength(password, min_length=min_length, require_special=require_special)
    if not all(strength.checks.values()):
        raise ValidationError(" ".join(strength.feedback))
    return password


def validate_settings_values(
    theme_mode: str,
    session_timeout_minutes: int,
    max_failed_login_attempts: int,
    lockout_duration_minutes: int,
) -> tuple[str, int, int, int]:
    cleaned_theme = theme_mode.strip().lower()
    if cleaned_theme not in {"dark", "oled"}:
        raise ValidationError("Theme mode must be 'dark' or 'oled'.")
    if not (5 <= session_timeout_minutes <= 1440):
        raise ValidationError("Session timeout must be between 5 and 1440 minutes.")
    if not (3 <= max_failed_login_attempts <= 20):
        raise ValidationError("Max failed login attempts must be between 3 and 20.")
    if not (1 <= lockout_duration_minutes <= 240):
        raise ValidationError("Lockout duration must be between 1 and 240 minutes.")
    return (
        cleaned_theme,
        int(session_timeout_minutes),
        int(max_failed_login_attempts),
        int(lockout_duration_minutes),
    )
