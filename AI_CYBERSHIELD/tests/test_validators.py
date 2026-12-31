"""Unit tests for authentication and settings input validators."""

from __future__ import annotations

import unittest

from backend.authentication.validators import (
    evaluate_password_strength,
    validate_email,
    validate_full_name,
    validate_password,
    validate_settings_values,
    validate_username,
)
from backend.exceptions import ValidationError


class TestValidators(unittest.TestCase):
    def test_username_validation(self) -> None:
        self.assertEqual(validate_username("  cyber_analyst.1 "), "cyber_analyst.1")
        for bad in ("ab", "-startsWithDash", "has space", "bad!char", "a" * 33):
            with self.assertRaises(ValidationError):
                validate_username(bad)

    def test_email_validation(self) -> None:
        self.assertEqual(validate_email("  Alice@Example.COM "), "alice@example.com")
        for bad in ("not-an-email", "missing@domain", "@example.com", "a@b."):
            with self.assertRaises(ValidationError):
                validate_email(bad)

    def test_full_name_validation(self) -> None:
        self.assertEqual(validate_full_name("  Alex   Morgan "), "Alex Morgan")
        with self.assertRaises(ValidationError):
            validate_full_name("A")
        with self.assertRaises(ValidationError):
            validate_full_name("Bad\nName")

    def test_password_strength_and_policy(self) -> None:
        weak = evaluate_password_strength("password")
        self.assertEqual(weak.label, "Weak")
        self.assertFalse(all(weak.checks.values()))

        strong = evaluate_password_strength("Cyb3r!Sh1eld#2026")
        self.assertEqual(strong.label, "Strong")
        self.assertTrue(all(strong.checks.values()))
        self.assertEqual(validate_password("Cyb3r!Sh1eld#2026"), "Cyb3r!Sh1eld#2026")

        with self.assertRaises(ValidationError):
            validate_password("short!A1")

    def test_settings_bounds(self) -> None:
        result = validate_settings_values("OLED", 45, 4, 20)
        self.assertEqual(result, ("oled", 45, 4, 20))
        with self.assertRaises(ValidationError):
            validate_settings_values("purple", 30, 5, 15)
        with self.assertRaises(ValidationError):
            validate_settings_values("dark", 1, 5, 15)
        with self.assertRaises(ValidationError):
            validate_settings_values("dark", 30, 1, 15)
        with self.assertRaises(ValidationError):
            validate_settings_values("dark", 30, 5, 0)


if __name__ == "__main__":
    unittest.main()
