"""Login screen for AI CyberShield Phase 1 (pure Python Kivy UI)."""

from __future__ import annotations

from typing import TYPE_CHECKING

from kivy.metrics import dp
from kivy.uix.anchorlayout import AnchorLayout
from kivy.uix.boxlayout import BoxLayout
from kivy.uix.scrollview import ScrollView
from kivy.uix.widget import Widget

from app.widgets.components import CyberCard, CyberTextInput, StatusBadge, StyledButton, make_label
from backend.exceptions import CyberShieldError

if TYPE_CHECKING:
    from app.cybershield_app import CyberShieldApp


def build_login_screen(app: CyberShieldApp) -> Widget:
    palette = app.palette
    scroll = ScrollView(do_scroll_x=False)
    anchor = AnchorLayout(anchor_x="center", anchor_y="center", size_hint_y=None)
    anchor.bind(minimum_height=anchor.setter("height"))

    container = BoxLayout(
        orientation="vertical",
        padding=dp(24),
        spacing=dp(16),
        size_hint=(1, None),
    )
    container.bind(minimum_height=container.setter("height"))

    # Responsive max card width
    card = CyberCard(palette, padding=dp(24), spacing=dp(14), size_hint=(1, None))
    card.bind(minimum_height=card.setter("height"))

    def _fit_width(*_: object) -> None:
        container.size_hint_x = None
        container.width = min(dp(460), max(dp(300), scroll.width - dp(16)))

    scroll.bind(width=_fit_width)
    _fit_width()

    badge_row = BoxLayout(orientation="horizontal", size_hint_y=None, height=dp(28), spacing=dp(8))
    badge_row.add_widget(StatusBadge("PHASE 1 CORE", palette.surface_elevated, palette.primary))
    badge_row.add_widget(StatusBadge("LOCAL SQLITE", palette.surface_elevated, palette.accent_info))
    badge_row.add_widget(Widget())
    card.add_widget(badge_row)

    card.add_widget(make_label("AI CyberShield", palette.text_primary, font_size_sp=26, bold=True))
    card.add_widget(
        make_label(
            "Sign in to access your local cybersecurity workspace and audit history.",
            palette.text_secondary,
            font_size_sp=13,
        )
    )

    feedback_lbl = make_label("", palette.danger, font_size_sp=13)
    card.add_widget(feedback_lbl)

    card.add_widget(make_label("Username or Email", palette.text_secondary, font_size_sp=12, bold=True))
    identifier_input = CyberTextInput(palette, hint="analyst or you@example.com")
    card.add_widget(identifier_input)

    card.add_widget(make_label("Password", palette.text_secondary, font_size_sp=12, bold=True))
    password_input = CyberTextInput(palette, hint="Enter your password", password=True)
    card.add_widget(password_input)

    def _submit() -> None:
        feedback_lbl.color = palette.danger
        try:
            result = app.ctx.auth.login(identifier_input.text, password_input.text)
            password_input.text = ""
            app.on_authenticated(result)
        except CyberShieldError as exc:
            feedback_lbl.text = exc.user_message
        except Exception:
            feedback_lbl.text = "Unable to sign in right now. Please try again."

    password_input.bind(on_text_validate=lambda *_: _submit())

    card.add_widget(StyledButton("Sign In", palette, variant="primary", on_press_cb=_submit))
    card.add_widget(
        StyledButton(
            "Create New Account",
            palette,
            variant="secondary",
            on_press_cb=lambda: app.navigate_to("register"),
        )
    )

    algo_note = (
        f"Password protection: {app.ctx.hasher.active_algorithm.upper()} · "
        f"Lockout after {app.ctx.config.max_failed_login_attempts} failed attempts."
    )
    card.add_widget(make_label(algo_note, palette.text_muted, font_size_sp=11, halign="center"))

    container.add_widget(card)
    anchor.add_widget(container)
    scroll.add_widget(anchor)
    return scroll
