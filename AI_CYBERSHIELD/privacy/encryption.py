"""Authenticated encryption module using cryptography.Fernet when installed,
with a stdlib Encrypt-then-MAC (PBKDF2 + SHA256-CTR + HMAC-SHA256) fallback.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from dataclasses import dataclass

from backend.exceptions import CyberShieldError

try:
    from cryptography.fernet import Fernet, InvalidToken

    _FERNET_AVAILABLE = True
except ImportError:  # pragma: no cover - used when cryptography wheel is absent
    Fernet = None  # type: ignore[assignment]
    InvalidToken = Exception  # type: ignore[assignment]
    _FERNET_AVAILABLE = False

_PBKDF2_ITERATIONS = 120_000


@dataclass(frozen=True)
class CipherEnvelope:
    """Serialized authenticated ciphertext paired with its cipher identifier."""

    ciphertext: str
    algorithm: str


def _keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    """Generate deterministic CTR-style SHA256 keystream blocks."""
    out = bytearray()
    counter = 0
    while len(out) < length:
        block = hashlib.sha256(enc_key + nonce + counter.to_bytes(8, "big")).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:length])


def _derive_master_bytes(passphrase: str, salt: bytes, dklen: int = 64) -> bytes:
    return hashlib.pbkdf2_hmac(
        "sha256",
        passphrase.encode("utf-8"),
        salt,
        _PBKDF2_ITERATIONS,
        dklen=dklen,
    )


class EncryptionManager:
    """Provides authenticated symmetric encryption for sensitive local records."""

    ALGO_FERNET = "fernet-aes128-hmac"
    ALGO_STDLIB = "pbkdf2-hmac-ctr-v1"

    @property
    def active_algorithm(self) -> str:
        return self.ALGO_FERNET if _FERNET_AVAILABLE else self.ALGO_STDLIB

    @property
    def is_cryptography_installed(self) -> bool:
        return _FERNET_AVAILABLE

    def encrypt(self, plaintext: str, passphrase: str) -> CipherEnvelope:
        if not passphrase or len(passphrase) < 6:
            raise CyberShieldError("Encryption passphrase must be at least 6 characters.")
        raw = plaintext.encode("utf-8")
        salt = secrets.token_bytes(16)

        if _FERNET_AVAILABLE and Fernet is not None:
            key = base64.urlsafe_b64encode(_derive_master_bytes(passphrase, salt, dklen=32))
            token = Fernet(key).encrypt(raw).decode("ascii")
            salt_b64 = base64.urlsafe_b64encode(salt).decode("ascii")
            return CipherEnvelope(
                ciphertext=f"$cs1$fernet${salt_b64}${token}",
                algorithm=self.ALGO_FERNET,
            )

        derived = _derive_master_bytes(passphrase, salt, dklen=64)
        enc_key, mac_key = derived[:32], derived[32:]
        nonce = secrets.token_bytes(16)
        stream = _keystream(enc_key, nonce, len(raw))
        ct = bytes(a ^ b for a, b in zip(raw, stream))
        tag = hmac.new(mac_key, salt + nonce + ct, hashlib.sha256).digest()

        payload = "$".join(
            [
                "$cs1",
                "ctr",
                base64.urlsafe_b64encode(salt).decode("ascii"),
                base64.urlsafe_b64encode(nonce).decode("ascii"),
                base64.urlsafe_b64encode(ct).decode("ascii"),
                base64.urlsafe_b64encode(tag).decode("ascii"),
            ]
        )
        return CipherEnvelope(ciphertext=payload, algorithm=self.ALGO_STDLIB)

    def decrypt(self, envelope_text: str, passphrase: str) -> str:
        if not passphrase:
            raise CyberShieldError("Passphrase is required to decrypt vault data.")
        parts = envelope_text.split("$")
        if len(parts) < 5 or parts[1] != "cs1":
            raise CyberShieldError("Encrypted payload format is invalid or corrupted.")

        scheme = parts[2]
        if scheme == "fernet":
            if not _FERNET_AVAILABLE or Fernet is None or len(parts) != 5:
                raise CyberShieldError("Install the 'cryptography' package to decrypt Fernet payloads.")
            salt = base64.urlsafe_b64decode(parts[3].encode("ascii"))
            key = base64.urlsafe_b64encode(_derive_master_bytes(passphrase, salt, dklen=32))
            try:
                return Fernet(key).decrypt(parts[4].encode("ascii")).decode("utf-8")
            except InvalidToken as exc:
                raise CyberShieldError("Decryption failed: incorrect passphrase or tampered data.") from exc

        if scheme == "ctr" and len(parts) == 7:
            try:
                salt = base64.urlsafe_b64decode(parts[3].encode("ascii"))
                nonce = base64.urlsafe_b64decode(parts[4].encode("ascii"))
                ct = base64.urlsafe_b64decode(parts[5].encode("ascii"))
                tag = base64.urlsafe_b64decode(parts[6].encode("ascii"))
            except ValueError as exc:
                raise CyberShieldError("Encrypted payload encoding is corrupted.") from exc

            derived = _derive_master_bytes(passphrase, salt, dklen=64)
            enc_key, mac_key = derived[:32], derived[32:]
            expected_tag = hmac.new(mac_key, salt + nonce + ct, hashlib.sha256).digest()
            if not hmac.compare_digest(expected_tag, tag):
                raise CyberShieldError("Decryption failed: incorrect passphrase or tampered data.")
            stream = _keystream(enc_key, nonce, len(ct))
            return bytes(a ^ b for a, b in zip(ct, stream)).decode("utf-8")

        raise CyberShieldError("Unsupported encrypted payload scheme.")
