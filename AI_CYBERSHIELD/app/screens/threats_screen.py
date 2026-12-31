"""Module 1: AI Threat Intelligence screen."""

from __future__ import annotations

from typing import TYPE_CHECKING

from kivy.metrics import dp
from kivy.uix.boxlayout import BoxLayout
from kivy.uix.scrollview import ScrollView
from kivy.uix.widget import Widget

from app.widgets.components import CyberCard, CyberTextInput, StatusBadge, StyledButton, make_label
from backend.exceptions import CyberShieldError

if TYPE_CHECKING:
    from app.cybershield_app import CyberShieldApp


def build_threats_screen(app: CyberShieldApp) -> Widget:
    palette = app.palette
    auth = app.current_auth
    if auth is None:
        return Widget()

    history = app.ctx.threats.list_history(auth.user.id)
    scroll = ScrollView(do_scroll_x=False)
    body = BoxLayout(orientation="vertical", padding=dp(16), spacing=dp(14), size_hint_y=None)
    body.bind(minimum_height=body.setter("height"))

    body.add_widget(make_label("AI Threat Intelligence", palette.text_primary, font_size_sp=22, bold=True))
    status_lbl = make_label("", palette.primary, font_size_sp=12)
    body.add_widget(status_lbl)

    card = CyberCard(palette, size_hint_y=None)
    card.bind(minimum_height=card.setter("height"))
    card.add_widget(make_label("Analyze Security Logs", palette.text_primary, font_size_sp=16, bold=True))
    log_input = CyberTextInput(palette, hint="Paste auth, server, or firewall log lines...", multiline=True, height=dp(120))
    card.add_widget(log_input)

    def _analyze() -> None:
        try:
            res = app.ctx.threats.analyze_logs(auth.user.id, log_input.text)
            status_lbl.color = palette.warning if res["risk_score"] >= 50 else palette.success
            status_lbl.text = f"{res['severity']} ({res['risk_score']}/100) — {res['summary']}"
            app.refresh_current_screen()
        except CyberShieldError as exc:
            status_lbl.color = palette.danger
            status_lbl.text = exc.user_message

    card.add_widget(StyledButton("Run AI Threat Analysis", palette, variant="primary", on_press_cb=_analyze))
    body.add_widget(card)

    hist_card = CyberCard(palette, size_hint_y=None)
    hist_card.bind(minimum_height=hist_card.setter("height"))
    hist_card.add_widget(make_label(f"Threat Investigation History ({len(history)})", palette.text_primary, font_size_sp=16, bold=True))
    if not history:
        hist_card.add_widget(make_label("No log analyses recorded yet.", palette.text_muted, font_size_sp=12))
    else:
        for item in history[:10]:
            sev = str(item["severity"])
            badge_c = palette.danger if sev == "CRITICAL" else (palette.warning if sev in {"HIGH", "MEDIUM"} else palette.success)
            row = BoxLayout(orientation="horizontal", spacing=dp(8), size_hint_y=None)
            row.bind(minimum_height=row.setter("height"))
            row.add_widget(StatusBadge(f"{sev} {item['risk_score']}", palette.surface_elevated, badge_c))
            row.add_widget(make_label(f"{item['category']}: {item['summary']}", palette.text_secondary, font_size_sp=12))
            hist_card.add_widget(row)
    body.add_widget(hist_card)

    scroll.add_widget(body)
    return scroll
