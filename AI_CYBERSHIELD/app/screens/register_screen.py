"""Registration screen with real-time password strength evaluation."""

from __future__ import annotations

from typing import TYPE_CHECKING

from kivy.metrics import dp
from kivy.uix.anchorlayout import AnchorLayout
from kivy.uix.boxlayout import BoxLayout
from kivy.uix.scrollview import ScrollView
from kivy.uix.widget import Widget

from app.widgets.components import CyberCard, CyberTextInput, StatusBadge, StyledButton, make_label
from backend.authentication.validators import evaluate_password_strength
from backend.exceptions import CyberShieldError

if TYPE_CHECKING:
    from app.cybershield_app import CyberShieldApp


def build_register_screen(app: CyberShieldApp) -> Widget:
    palette = app.palette
    scroll = ScrollView(do_scroll_x=False)
    anchor = AnchorLayout(anchor_x="center", anchor_y="center", size_hint_y=None)
    anchor.bind(minimum_height=anchor.setter("height"))

    container = BoxLayout(orientation="vertical", padding=dp(24), spacing=dp(16), size_hint=(1, None))
    container.bind(minimum_height=container.setter("height"))

    card = CyberCard(palette, padding=dp(24), spacing=dp(12), size_hint=(1, None))
    card.bind(minimum_height=card.setter("height"))

    def _fit_width(*_: object) -> None:
        container.size_hint_x = None
        container.width = min(dp(480), max(dp(300), scroll.width - dp(16)))

    scroll.bind(width=_fit_width)
    _fit_width()

    top_row = BoxLayout(orientation="horizontal", size_hint_y=None, height=dp(28), spacing=dp(8))
    top_row.add_widget(StatusBadge("NEW ACCOUNT", palette.surface_elevated, palette.primary))
    top_row.add_widget(Widget())
    card.add_widget(top_row)

    card.add_widget(make_label("Create Account", palette.text_primary, font_size_sp=24, bold=True))
    card.add_widget(
        make_label(
            "Accounts are stored locally in SQLite using salted password hashes.",
            palette.text_secondary,
            font_size_sp=13,
        )
    )

    feedback_lbl = make_label("", palette.danger, font_size_sp=13)
    card.add_widget(feedback_lbl)

    card.add_widget(make_label("Full Name", palette.text_secondary, font_size_sp=12, bold=True))
    name_input = CyberTextInput(palette, hint="e.g. Alex Morgan")
    card.add_widget(name_input)

    card.add_widget(make_label("Username", palette.text_secondary, font_size_sp=12, bold=True))
    username_input = CyberTextInput(palette, hint="3-32 characters (letters, digits, _, ., -)")
    card.add_widget(username_input)

    card.add_widget(make_label("Email Address", palette.text_secondary, font_size_sp=12, bold=True))
    email_input = CyberTextInput(palette, hint="you@example.com")
    card.add_widget(email_input)

    card.add_widget(make_label("Password", palette.text_secondary, font_size_sp=12, bold=True))
    password_input = CyberTextInput(
        palette,
        hint=f"At least {app.ctx.config.min_password_length} chars, mixed case, digit & symbol",
        password=True,
    )
    card.add_widget(password_input)

    strength_lbl = make_label("Strength: Enter a password", palette.text_muted, font_size_sp=12)
    card.add_widget(strength_lbl)

    def _update_strength(*_: object) -> None:
        if not password_input.text:
            strength_lbl.text = "Strength: Enter a password"
            strength_lbl.color = palette.text_muted
            return
        res = evaluate_password_strength(
            password_input.text,
            min_length=app.ctx.config.min_password_length,
            require_special=app.ctx.config.require_special_char,
        )
        color_map = {
            "Strong": palette.success,
            "Good": palette.primary,
            "Fair": palette.warning,
            "Weak": palette.danger,
        }
        strength_lbl.color = color_map.get(res.label, palette.text_secondary)
        hint_text = f" · {res.feedback[0]}" if res.feedback else " · Meets policy"
        strength_lbl.text = f"Strength: {res.label} ({res.score}/100){hint_text}"

    password_input.bind(text=_update_strength)

    card.add_widget(make_label("Confirm Password", palette.text_secondary, font_size_sp=12, bold=True))
    confirm_input = CyberTextInput(palette, hint="Re-enter your password", password=True)
    card.add_widget(confirm_input)

    def _submit() -> None:
        try:
            result = app.ctx.auth.register_user(
                username=username_input.text,
                email=email_input.text,
                full_name=name_input.text,
                password=password_input.text,
                confirm_password=confirm_input.text,
            )
            password_input.text = ""
            confirm_input.text = ""
            app.on_authenticated(result)
        except CyberShieldError as exc:
            feedback_lbl.text = exc.user_message
        except Exception:
            feedback_lbl.text = "Could not create account right now. Please try again."

    card.add_widget(StyledButton("Create Account", palette, variant="primary", on_press_cb=_submit))
    card.add_widget(
        StyledButton(
            "Back to Sign In",
            palette,
            variant="secondary",
            on_press_cb=lambda: app.navigate_to("login", replace=True),
        )
    )

    container.add_widget(card)
    anchor.add_widget(container)
    scroll.add_widget(anchor)
    return scroll
