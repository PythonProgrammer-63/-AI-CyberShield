"""Encrypted per-user vault persisted in SQLite (no plaintext secrets stored)."""

from __future__ import annotations

from backend.database.module_repository import ModuleDataRepository
from backend.exceptions import CyberShieldError, ValidationError
from privacy.encryption import EncryptionManager


class SecureVault:
    """Stores encrypted personal security notes and IOC knowledge per user."""

    def __init__(self, repo: ModuleDataRepository, crypto: EncryptionManager | None = None) -> None:
        self._repo = repo
        self._crypto = crypto or EncryptionManager()

    @property
    def active_algorithm(self) -> str:
        return self._crypto.active_algorithm

    def put(self, user_id: int, item_key: str, secret_value: str, passphrase: str) -> str:
        clean_key = item_key.strip()
        if not clean_key or len(clean_key) > 80:
            raise ValidationError("Vault key must be 1 to 80 characters.")
        if not secret_value:
            raise ValidationError("Vault value cannot be empty.")

        envelope = self._crypto.encrypt(secret_value, passphrase)
        self._repo.upsert_vault_item(user_id, clean_key, envelope.ciphertext, envelope.algorithm)
        return envelope.algorithm

    def get(self, user_id: int, item_key: str, passphrase: str) -> str:
        record = self._repo.get_vault_item(user_id, item_key.strip())
        if record is None:
            raise CyberShieldError("No vault entry found for that key.")
        return self._crypto.decrypt(record["ciphertext"], passphrase)

    def list_keys(self, user_id: int) -> list[dict[str, str]]:
        return self._repo.list_vault_keys(user_id)
