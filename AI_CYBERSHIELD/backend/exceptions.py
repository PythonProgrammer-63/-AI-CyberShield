"""Domain exception hierarchy providing safe, user-facing error messages."""

from __future__ import annotations


class CyberShieldError(Exception):
    """Base exception for expected AI CyberShield errors."""

    def __init__(self, user_message: str, internal_detail: str | None = None) -> None:
        super().__init__(internal_detail or user_message)
        self.user_message = user_message
        self.internal_detail = internal_detail or user_message


class ValidationError(CyberShieldError):
    """Raised when user input fails strict validation rules."""


class AuthenticationError(CyberShieldError):
    """Raised on invalid credentials or missing/expired sessions."""


class AccountLockedError(AuthenticationError):
    """Raised when an account is temporarily locked due to failed attempts."""

    def __init__(self, user_message: str, remaining_seconds: int) -> None:
        super().__init__(user_message, f"locked_remaining={remaining_seconds}s")
        self.remaining_seconds = remaining_seconds


class AuthorizationError(CyberShieldError):
    """Raised when an operation lacks an authenticated or authorized context."""


class DuplicateAccountError(CyberShieldError):
    """Raised when registering an account with an existing username or email."""


class DatabaseError(CyberShieldError):
    """Raised on recoverable SQLite persistence failures."""
