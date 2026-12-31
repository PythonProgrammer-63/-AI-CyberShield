"""Dark and OLED cybersecurity palettes (pure Python, no external UI dependencies)."""

from __future__ import annotations

from dataclasses import dataclass

RGBA = tuple[float, float, float, float]


def hex_to_rgba(hex_color: str, alpha: float = 1.0) -> RGBA:
    """Convert '#RRGGBB' into normalized Kivy RGBA tuple."""
    cleaned = hex_color.strip().lstrip("#")
    if len(cleaned) != 6:
        raise ValueError(f"Expected 6-digit hex color, got '{hex_color}'.")
    r = int(cleaned[0:2], 16) / 255.0
    g = int(cleaned[2:4], 16) / 255.0
    b = int(cleaned[4:6], 16) / 255.0
    return (r, g, b, alpha)


@dataclass(frozen=True)
class CyberPalette:
    """Centralized semantic color tokens for AI CyberShield."""

    name: str
    background: RGBA
    surface: RGBA
    surface_elevated: RGBA
    surface_outline: RGBA
    primary: RGBA
    primary_dark: RGBA
    primary_hex: str
    accent_info: RGBA
    success: RGBA
    warning: RGBA
    danger: RGBA
    text_primary: RGBA
    text_secondary: RGBA
    text_muted: RGBA
    on_primary: RGBA


DARK_PALETTE = CyberPalette(
    name="dark",
    background=hex_to_rgba("#0B1120"),
    surface=hex_to_rgba("#111A2E"),
    surface_elevated=hex_to_rgba("#17233B"),
    surface_outline=hex_to_rgba("#243452"),
    primary=hex_to_rgba("#00D4AA"),
    primary_dark=hex_to_rgba("#00A383"),
    primary_hex="#00D4AA",
    accent_info=hex_to_rgba("#38BDF8"),
    success=hex_to_rgba("#22C55E"),
    warning=hex_to_rgba("#F59E0B"),
    danger=hex_to_rgba("#EF4444"),
    text_primary=hex_to_rgba("#F1F5F9"),
    text_secondary=hex_to_rgba("#94A3B8"),
    text_muted=hex_to_rgba("#64748B"),
    on_primary=hex_to_rgba("#06211B"),
)

OLED_PALETTE = CyberPalette(
    name="oled",
    background=hex_to_rgba("#000000"),
    surface=hex_to_rgba("#0A0F1A"),
    surface_elevated=hex_to_rgba("#121B2D"),
    surface_outline=hex_to_rgba("#1E293B"),
    primary=hex_to_rgba("#14F1C9"),
    primary_dark=hex_to_rgba("#0AB898"),
    primary_hex="#14F1C9",
    accent_info=hex_to_rgba("#60A5FA"),
    success=hex_to_rgba("#4ADE80"),
    warning=hex_to_rgba("#FBBF24"),
    danger=hex_to_rgba("#F87171"),
    text_primary=hex_to_rgba("#F8FAFC"),
    text_secondary=hex_to_rgba("#94A3B8"),
    text_muted=hex_to_rgba("#64748B"),
    on_primary=hex_to_rgba("#041914"),
)


def get_palette(mode: str) -> CyberPalette:
    """Return the active palette matching 'dark' or 'oled'."""
    return OLED_PALETTE if str(mode).strip().lower() == "oled" else DARK_PALETTE
