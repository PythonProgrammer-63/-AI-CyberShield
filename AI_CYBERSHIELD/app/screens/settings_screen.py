"""Basic security and appearance settings screen for AI CyberShield Phase 1."""

from __future__ import annotations

from typing import TYPE_CHECKING

from kivy.metrics import dp
from kivy.uix.boxlayout import BoxLayout
from kivy.uix.scrollview import ScrollView
from kivy.uix.switch import Switch
from kivy.uix.widget import Widget

from app.widgets.components import CyberCard, CyberTextInput, StatusBadge, StyledButton, make_label
from backend.exceptions import CyberShieldError

if TYPE_CHECKING:
    from app.cybershield_app import CyberShieldApp


def build_settings_screen(app: CyberShieldApp) -> Widget:
    palette = app.palette
    auth = app.current_auth
    if auth is None:
        return Widget()

    current = app.ctx.settings.get_settings(auth.user.id)

    scroll = ScrollView(do_scroll_x=False)
    body = BoxLayout(orientation="vertical", padding=dp(16), spacing=dp(16), size_hint_y=None)
    body.bind(minimum_height=body.setter("height"))

    body.add_widget(make_label("Settings & Account Security", palette.text_primary, font_size_sp=22, bold=True))
    body.add_widget(
        make_label(
            "All settings persist per user in the local SQLite database.",
            palette.text_secondary,
            font_size_sp=13,
        )
    )

    feedback_lbl = make_label("", palette.primary, font_size_sp=13)
    body.add_widget(feedback_lbl)

    # Preferences Card
    prefs_card = CyberCard(palette, size_hint_y=None)
    prefs_card.bind(minimum_height=prefs_card.setter("height"))
    prefs_card.add_widget(make_label("Security & Appearance", palette.text_primary, font_size_sp=16, bold=True))

    selected_theme = {"mode": current.theme_mode}
    theme_row = BoxLayout(orientation="horizontal", spacing=dp(10), size_hint_y=None, height=dp(48))
    theme_label = make_label(f"Theme Mode: {current.theme_mode.upper()}", palette.text_secondary, font_size_sp=13)
    theme_row.add_widget(theme_label)

    def _toggle_theme() -> None:
        selected_theme["mode"] = "oled" if selected_theme["mode"] == "dark" else "dark"
        theme_label.text = f"Theme Mode: {selected_theme['mode'].upper()}"

    theme_row.add_widget(StyledButton("Switch Dark / OLED", palette, variant="secondary", on_press_cb=_toggle_theme))
    prefs_card.add_widget(theme_row)

    prefs_card.add_widget(make_label("Session Timeout (minutes, 5-1440)", palette.text_secondary, font_size_sp=12, bold=True))
    timeout_input = CyberTextInput(palette, hint="30", input_filter="int")
    timeout_input.text = str(current.session_timeout_minutes)
    prefs_card.add_widget(timeout_input)

    prefs_card.add_widget(make_label("Max Failed Login Attempts (3-20)", palette.text_secondary, font_size_sp=12, bold=True))
    attempts_input = CyberTextInput(palette, hint="5", input_filter="int")
    attempts_input.text = str(current.max_failed_login_attempts)
    prefs_card.add_widget(attempts_input)

    prefs_card.add_widget(make_label("Lockout Duration (minutes, 1-240)", palette.text_secondary, font_size_sp=12, bold=True))
    lockout_input = CyberTextInput(palette, hint="15", input_filter="int")
    lockout_input.text = str(current.lockout_duration_minutes)
    prefs_card.add_widget(lockout_input)

    audit_row = BoxLayout(orientation="horizontal", size_hint_y=None, height=dp(48), spacing=dp(8))
    audit_row.add_widget(make_label("Enable Audit Logging", palette.text_primary, font_size_sp=13))
    audit_switch = Switch(active=current.audit_logging_enabled, size_hint_x=None, width=dp(72))
    audit_row.add_widget(audit_switch)
    prefs_card.add_widget(audit_row)

    autolock_row = BoxLayout(orientation="horizontal", size_hint_y=None, height=dp(48), spacing=dp(8))
    autolock_row.add_widget(make_label("Auto-Lock on Background (Phase 4 Mobile Hook)", palette.text_primary, font_size_sp=13))
    autolock_switch = Switch(active=current.auto_lock_on_background, size_hint_x=None, width=dp(72))
    autolock_row.add_widget(autolock_switch)
    prefs_card.add_widget(autolock_row)

    def _save_prefs() -> None:
        try:
            updated = app.ctx.settings.update_settings(
                user=auth.user,
                theme_mode=selected_theme["mode"],
                session_timeout_minutes=int(timeout_input.text or "0"),
                max_failed_login_attempts=int(attempts_input.text or "0"),
                lockout_duration_minutes=int(lockout_input.text or "0"),
                audit_logging_enabled=audit_switch.active,
                auto_lock_on_background=autolock_switch.active,
            )
            app.apply_settings_update(updated)
            feedback_lbl.color = palette.success
            feedback_lbl.text = "Settings saved to SQLite."
        except (ValueError, CyberShieldError) as exc:
            feedback_lbl.color = palette.danger
            feedback_lbl.text = exc.user_message if isinstance(exc, CyberShieldError) else "Enter valid numeric values."

    prefs_card.add_widget(StyledButton("Save Settings", palette, variant="primary", on_press_cb=_save_prefs))
    body.add_widget(prefs_card)

    # Password Change Card
    pw_card = CyberCard(palette, size_hint_y=None)
    pw_card.bind(minimum_height=pw_card.setter("height"))
    pw_card.add_widget(make_label("Change Password", palette.text_primary, font_size_sp=16, bold=True))
    pw_card.add_widget(
        make_label(
            "Updating your password revokes all active sessions for security.",
            palette.text_secondary,
            font_size_sp=12,
        )
    )
    current_pw = CyberTextInput(palette, hint="Current password", password=True)
    new_pw = CyberTextInput(palette, hint="New strong password", password=True)
    confirm_pw = CyberTextInput(palette, hint="Confirm new password", password=True)
    pw_card.add_widget(current_pw)
    pw_card.add_widget(new_pw)
    pw_card.add_widget(confirm_pw)

    def _change_password() -> None:
        try:
            app.ctx.auth.change_password(
                raw_token=auth.raw_token,
                current_password=current_pw.text,
                new_password=new_pw.text,
                confirm_new_password=confirm_pw.text,
            )
            app.logout_user()
        except CyberShieldError as exc:
            feedback_lbl.color = palette.danger
            feedback_lbl.text = exc.user_message

    pw_card.add_widget(StyledButton("Update Password & Sign Out", palette, variant="secondary", on_press_cb=_change_password))
    body.add_widget(pw_card)

    # Session & Account Card
    session_card = CyberCard(palette, size_hint_y=None)
    session_card.bind(minimum_height=session_card.setter("height"))
    head = BoxLayout(orientation="horizontal", size_hint_y=None, height=dp(28), spacing=dp(8))
    head.add_widget(make_label("Current Session", palette.text_primary, font_size_sp=16, bold=True))
    head.add_widget(StatusBadge("AUTHENTICATED", palette.surface_elevated, palette.primary))
    session_card.add_widget(head)
    session_card.add_widget(
        make_label(
            f"Account: {auth.user.email} · Device: {auth.session.device_label}\n"
            f"Hash Algorithm: {auth.user.password_algo.upper()}",
            palette.text_secondary,
            font_size_sp=12,
        )
    )
    session_card.add_widget(StyledButton("Sign Out", palette, variant="danger", on_press_cb=app.logout_user))
    body.add_widget(session_card)

    scroll.add_widget(body)
    return scroll
