"""Unit tests for ScreenRouter, CyberPalette, and pure-Python syntax validity."""

from __future__ import annotations

import py_compile
import unittest
from pathlib import Path

from app.navigation.router import ScreenRouter
from app.theme.palette import get_palette, hex_to_rgba
from backend.exceptions import AuthorizationError


class TestNavigationAndTheme(unittest.TestCase):
    def test_router_blocks_protected_screens_when_logged_out(self) -> None:
        router = ScreenRouter(initial_route="login")
        with self.assertRaises(AuthorizationError):
            router.navigate("dashboard", is_authenticated=False)
        self.assertEqual(router.navigate("register", is_authenticated=False), "register")
        self.assertEqual(router.go_back(is_authenticated=False), "login")

    def test_router_authenticated_navigation_and_back_stack(self) -> None:
        router = ScreenRouter(initial_route="login")
        router.reset_to("dashboard")
        self.assertEqual(router.navigate("settings", is_authenticated=True), "settings")
        self.assertEqual(router.navigate("network", is_authenticated=True), "network")
        self.assertEqual(router.go_back(is_authenticated=True), "settings")
        self.assertEqual(router.go_back(is_authenticated=True), "dashboard")

    def test_palettes_and_hex_conversion(self) -> None:
        dark = get_palette("dark")
        oled = get_palette("oled")
        self.assertEqual(dark.name, "dark")
        self.assertEqual(oled.name, "oled")
        self.assertEqual(oled.background, (0.0, 0.0, 0.0, 1.0))
        self.assertEqual(len(hex_to_rgba("#00D4AA")), 4)
        with self.assertRaises(ValueError):
            hex_to_rgba("#FFF")

    def test_all_python_files_compile_cleanly(self) -> None:
        root = Path(__file__).resolve().parent.parent
        py_files = sorted(root.rglob("*.py"))
        self.assertGreaterEqual(len(py_files), 15)
        for py_file in py_files:
            py_compile.compile(str(py_file), doraise=True)


if __name__ == "__main__":
    unittest.main()
