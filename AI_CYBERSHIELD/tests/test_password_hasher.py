"""Unit tests for PasswordHasher (Argon2id/scrypt)."""

from __future__ import annotations

import unittest

from backend.authentication.password_hasher import PasswordHasher


class TestPasswordHasher(unittest.TestCase):
    def setUp(self) -> None:
        self.hasher = PasswordHasher(scrypt_n=1024, scrypt_r=8, scrypt_p=1, prefer_argon2=False)

    def test_hash_and_verify_roundtrip(self) -> None:
        hashed = self.hasher.hash_password("S3cur3!Shield#2026")
        self.assertTrue(hashed.encoded_hash.startswith("$scrypt$"))
        self.assertEqual(hashed.algorithm, "scrypt")
        self.assertTrue(self.hasher.verify_password("S3cur3!Shield#2026", hashed.encoded_hash))
        self.assertFalse(self.hasher.verify_password("wrong-password", hashed.encoded_hash))

    def test_salts_are_unique(self) -> None:
        first = self.hasher.hash_password("SameStr0ng!Pass")
        second = self.hasher.hash_password("SameStr0ng!Pass")
        self.assertNotEqual(first.encoded_hash, second.encoded_hash)

    def test_malformed_hash_rejected_safely(self) -> None:
        self.assertFalse(self.hasher.verify_password("abc", ""))
        self.assertFalse(self.hasher.verify_password("abc", "$scrypt$bad$data"))
        self.assertFalse(self.hasher.verify_password("abc", "plaintext"))

    def test_needs_rehash_detects_parameter_upgrade(self) -> None:
        old_hasher = PasswordHasher(scrypt_n=1024, scrypt_r=8, scrypt_p=1, prefer_argon2=False)
        new_hasher = PasswordHasher(scrypt_n=2048, scrypt_r=8, scrypt_p=1, prefer_argon2=False)
        old_encoded = old_hasher.hash_password("Str0ng!Pass123").encoded_hash
        self.assertFalse(old_hasher.needs_rehash(old_encoded))
        self.assertTrue(new_hasher.needs_rehash(old_encoded))
        self.assertTrue(old_hasher.needs_rehash("legacy-hash"))

    def test_empty_password_raises(self) -> None:
        with self.assertRaises(ValueError):
            self.hasher.hash_password("")


if __name__ == "__main__":
    unittest.main()
