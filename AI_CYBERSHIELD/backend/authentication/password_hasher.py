"""Password hashing using Argon2id (when argon2-cffi is installed) with scrypt fallback."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from dataclasses import dataclass

try:
    from argon2 import PasswordHasher as _Argon2Hasher
    from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

    _ARGON2_AVAILABLE = True
except ImportError:  # pragma: no cover - exercised when argon2-cffi is absent
    _Argon2Hasher = None
    InvalidHashError = Exception
    VerificationError = Exception
    VerifyMismatchError = Exception
    _ARGON2_AVAILABLE = False


@dataclass(frozen=True)
class HashedPassword:
    """Encoded password hash paired with the algorithm identifier."""

    encoded_hash: str
    algorithm: str


class PasswordHasher:
    """Secure password hasher supporting Argon2id primary and stdlib scrypt fallback."""

    ALGO_ARGON2ID = "argon2id"
    ALGO_SCRYPT = "scrypt"

    def __init__(
        self,
        scrypt_n: int = 2**14,
        scrypt_r: int = 8,
        scrypt_p: int = 1,
        prefer_argon2: bool = True,
    ) -> None:
        self._scrypt_n = scrypt_n
        self._scrypt_r = scrypt_r
        self._scrypt_p = scrypt_p
        self._argon2 = (
            _Argon2Hasher(time_cost=3, memory_cost=65536, parallelism=2)
            if (prefer_argon2 and _ARGON2_AVAILABLE and _Argon2Hasher is not None)
            else None
        )

    @property
    def active_algorithm(self) -> str:
        """Return the algorithm used for newly created password hashes."""
        return self.ALGO_ARGON2ID if self._argon2 is not None else self.ALGO_SCRYPT

    @property
    def is_argon2_available(self) -> bool:
        return _ARGON2_AVAILABLE

    def hash_password(self, password: str) -> HashedPassword:
        """Hash a password with a fresh cryptographically random salt."""
        if not isinstance(password, str) or not password:
            raise ValueError("Password must be a non-empty string.")

        if self._argon2 is not None:
            encoded = self._argon2.hash(password)
            return HashedPassword(encoded_hash=encoded, algorithm=self.ALGO_ARGON2ID)

        salt = secrets.token_bytes(16)
        derived = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=self._scrypt_n,
            r=self._scrypt_r,
            p=self._scrypt_p,
            dklen=32,
        )
        salt_b64 = base64.b64encode(salt).decode("ascii")
        dk_b64 = base64.b64encode(derived).decode("ascii")
        encoded = f"$scrypt$n={self._scrypt_n},r={self._scrypt_r},p={self._scrypt_p}${salt_b64}${dk_b64}"
        return HashedPassword(encoded_hash=encoded, algorithm=self.ALGO_SCRYPT)

    def verify_password(self, password: str, encoded_hash: str) -> bool:
        """Verify a plaintext password against a stored Argon2id or scrypt hash."""
        if not isinstance(password, str) or not isinstance(encoded_hash, str) or not encoded_hash:
            return False

        if encoded_hash.startswith("$argon2"):
            if not _ARGON2_AVAILABLE or _Argon2Hasher is None:
                return False
            verifier = self._argon2 or _Argon2Hasher()
            try:
                return bool(verifier.verify(encoded_hash, password))
            except (VerifyMismatchError, VerificationError, InvalidHashError):
                return False

        if encoded_hash.startswith("$scrypt$"):
            return self._verify_scrypt(password, encoded_hash)

        return False

    def needs_rehash(self, encoded_hash: str) -> bool:
        """Signal whether an existing hash should be upgraded on successful login."""
        if self._argon2 is not None:
            if not encoded_hash.startswith("$argon2"):
                return True
            try:
                return bool(self._argon2.check_needs_rehash(encoded_hash))
            except (InvalidHashError, VerificationError):
                return True

        if not encoded_hash.startswith("$scrypt$"):
            return True

        params = self._parse_scrypt_params(encoded_hash)
        if params is None:
            return True
        n, r, p, _, _ = params
        return (n, r, p) != (self._scrypt_n, self._scrypt_r, self._scrypt_p)

    def _verify_scrypt(self, password: str, encoded_hash: str) -> bool:
        params = self._parse_scrypt_params(encoded_hash)
        if params is None:
            return False
        n, r, p, salt, expected = params
        try:
            derived = hashlib.scrypt(
                password.encode("utf-8"),
                salt=salt,
                n=n,
                r=r,
                p=p,
                dklen=len(expected),
            )
        except ValueError:
            return False
        return hmac.compare_digest(derived, expected)

    @staticmethod
    def _parse_scrypt_params(encoded_hash: str) -> tuple[int, int, int, bytes, bytes] | None:
        parts = encoded_hash.split("$")
        if len(parts) != 5 or parts[1] != "scrypt":
            return None
        try:
            kv = dict(item.split("=", 1) for item in parts[2].split(","))
            n = int(kv["n"])
            r = int(kv["r"])
            p = int(kv["p"])
            salt = base64.b64decode(parts[3].encode("ascii"), validate=True)
            expected = base64.b64decode(parts[4].encode("ascii"), validate=True)
            if n < 1024 or r < 1 or p < 1 or len(salt) < 8 or len(expected) < 16:
                return None
            return n, r, p, salt, expected
        except (ValueError, KeyError):
            return None
