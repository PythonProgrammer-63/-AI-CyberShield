"""Pure-Python dark cybersecurity UI components built on Kivy core widgets.

Using Kivy's core widgets with crisp custom Canvas rounded surfaces guarantees
consistent appearance across Kivy 2.3 and KivyMD 1.x/2.x without version-fragile KV rules.
"""

from __future__ import annotations

from typing import Callable

from kivy.graphics import Color, Line, RoundedRectangle
from kivy.metrics import dp, sp
from kivy.uix.boxlayout import BoxLayout
from kivy.uix.button import Button
from kivy.uix.label import Label
from kivy.uix.textinput import TextInput

from app.theme.palette import CyberPalette, RGBA


class CyberCard(BoxLayout):
    """Elevated rounded card container with subtle cybersecurity border."""

    def __init__(
        self,
        palette: CyberPalette,
        elevated: bool = False,
        border_color: RGBA | None = None,
        radius: float = 14,
        **kwargs,
    ) -> None:
        kwargs.setdefault("orientation", "vertical")
        kwargs.setdefault("padding", dp(16))
        kwargs.setdefault("spacing", dp(8))
        super().__init__(**kwargs)
        self._bg_rgba = palette.surface_elevated if elevated else palette.surface
        self._border_rgba = border_color or palette.surface_outline
        self._radius = dp(radius)

        with self.canvas.before:
            self._bg_color = Color(*self._bg_rgba)
            self._bg_rect = RoundedRectangle(pos=self.pos, size=self.size, radius=[self._radius])
            self._border_color = Color(*self._border_rgba)
            self._border_line = Line(
                rounded_rectangle=(self.x, self.y, self.width, self.height, self._radius),
                width=1.0,
            )

        self.bind(pos=self._sync_canvas, size=self._sync_canvas)

    def _sync_canvas(self, *_: object) -> None:
        self._bg_rect.pos = self.pos
        self._bg_rect.size = self.size
        self._border_line.rounded_rectangle = (self.x, self.y, self.width, self.height, self._radius)


class StatusBadge(Label):
    """Compact pill label for phase/severity/posture status."""

    def __init__(self, text: str, bg_color: RGBA, fg_color: RGBA, **kwargs) -> None:
        kwargs.setdefault("size_hint", (None, None))
        kwargs.setdefault("height", dp(26))
        kwargs.setdefault("font_size", sp(11))
        kwargs.setdefault("bold", True)
        kwargs.setdefault("halign", "center")
        kwargs.setdefault("valign", "middle")
        super().__init__(text=text, color=fg_color, **kwargs)
        self.texture_update()
        self.width = max(dp(64), self.texture_size[0] + dp(20))

        with self.canvas.before:
            self._bg_color = Color(*bg_color)
            self._bg_rect = RoundedRectangle(pos=self.pos, size=self.size, radius=[dp(13)])
        self.bind(pos=self._sync_bg, size=self._sync_bg, texture_size=self._sync_width)

    def _sync_bg(self, *_: object) -> None:
        self._bg_rect.pos = self.pos
        self._bg_rect.size = self.size

    def _sync_width(self, *_: object) -> None:
        self.width = max(dp(64), self.texture_size[0] + dp(20))


class StyledButton(Button):
    """Accessible (>= 48dp height) rounded button matching CyberPalette."""

    def __init__(
        self,
        text: str,
        palette: CyberPalette,
        variant: str = "primary",
        on_press_cb: Callable[[], None] | None = None,
        **kwargs,
    ) -> None:
        kwargs.setdefault("size_hint_y", None)
        kwargs.setdefault("height", dp(48))
        kwargs.setdefault("font_size", sp(14))
        kwargs.setdefault("bold", True)
        kwargs.setdefault("background_normal", "")
        kwargs.setdefault("background_down", "")
        kwargs.setdefault("background_color", (0, 0, 0, 0))
        super().__init__(text=text, **kwargs)

        if variant == "primary":
            self._base_bg = palette.primary
            self._down_bg = palette.primary_dark
            self.color = palette.on_primary
            self._border_rgba = palette.primary
        elif variant == "danger":
            self._base_bg = palette.danger
            self._down_bg = (0.78, 0.2, 0.2, 1.0)
            self.color = (1, 1, 1, 1)
            self._border_rgba = palette.danger
        else:
            self._base_bg = palette.surface_elevated
            self._down_bg = palette.surface_outline
            self.color = palette.text_primary
            self._border_rgba = palette.surface_outline

        with self.canvas.before:
            self._bg_color = Color(*self._base_bg)
            self._bg_rect = RoundedRectangle(pos=self.pos, size=self.size, radius=[dp(10)])
            self._border_color = Color(*self._border_rgba)
            self._border_line = Line(
                rounded_rectangle=(self.x, self.y, self.width, self.height, dp(10)),
                width=1.0,
            )

        self.bind(pos=self._sync_canvas, size=self._sync_canvas, state=self._sync_state)
        if on_press_cb is not None:
            self.bind(on_release=lambda *_: on_press_cb())

    def _sync_canvas(self, *_: object) -> None:
        self._bg_rect.pos = self.pos
        self._bg_rect.size = self.size
        self._border_line.rounded_rectangle = (self.x, self.y, self.width, self.height, dp(10))

    def _sync_state(self, *_: object) -> None:
        self._bg_color.rgba = self._down_bg if self.state == "down" else self._base_bg


class CyberTextInput(TextInput):
    """Dark rounded single-line input with readable contrast and 48dp minimum height."""

    def __init__(self, palette: CyberPalette, hint: str = "", password: bool = False, **kwargs) -> None:
        kwargs.setdefault("multiline", False)
        kwargs.setdefault("write_tab", False)
        kwargs.setdefault("size_hint_y", None)
        kwargs.setdefault("height", dp(48))
        kwargs.setdefault("padding", [dp(14), dp(13), dp(14), dp(12)])
        kwargs.setdefault("font_size", sp(14))
        super().__init__(
            hint_text=hint,
            password=password,
            foreground_color=palette.text_primary,
            hint_text_color=palette.text_muted,
            cursor_color=palette.primary,
            background_normal="",
            background_active="",
            background_color=palette.surface_elevated,
            **kwargs,
        )


def make_label(
    text: str,
    color: RGBA,
    font_size_sp: float = 14,
    bold: bool = False,
    halign: str = "left",
    height_dp: float | None = None,
) -> Label:
    """Create a properly wrapped Kivy label that resizes cleanly inside ScrollViews."""
    lbl = Label(
        text=text,
        color=color,
        font_size=sp(font_size_sp),
        bold=bold,
        halign=halign,
        valign="middle",
        size_hint_y=None,
    )
    if height_dp is not None:
        lbl.height = dp(height_dp)
        lbl.bind(width=lambda inst, w: setattr(inst, "text_size", (w, None)))
    else:
        lbl.bind(
            width=lambda inst, w: setattr(inst, "text_size", (max(w, dp(1)), None)),
            texture_size=lambda inst, ts: setattr(inst, "height", max(dp(18), ts[1] + dp(4))),
        )
    return lbl
