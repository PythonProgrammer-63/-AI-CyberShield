"""Module 5: AI Phishing & Scam Detector screen."""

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


def build_phishing_screen(app: CyberShieldApp) -> Widget:
    palette = app.palette
    auth = app.current_auth
    if auth is None:
        return Widget()

    history = app.ctx.phishing.list_history(auth.user.id)
    scroll = ScrollView(do_scroll_x=False)
    body = BoxLayout(orientation="vertical", padding=dp(16), spacing=dp(14), size_hint_y=None)
    body.bind(minimum_height=body.setter("height"))

    body.add_widget(make_label("AI Phishing & Scam Detector", palette.text_primary, font_size_sp=22, bold=True))
    status_lbl = make_label("", palette.primary, font_size_sp=12)
    body.add_widget(status_lbl)

    card = CyberCard(palette, size_hint_y=None)
    card.bind(minimum_height=card.setter("height"))
    card.add_widget(make_label("Inspect URL, Email, or Scam Message", palette.text_primary, font_size_sp=16, bold=True))
    indicator_input = CyberTextInput(palette, hint="Paste suspicious URL or message text...", multiline=True, height=dp(110))
    card.add_widget(indicator_input)

    def _inspect() -> None:
        try:
            res = app.ctx.phishing.analyze(auth.user.id, indicator_input.text)
            status_lbl.color = palette.danger if res["risk_score"] >= 60 else (palette.warning if res["risk_score"] >= 30 else palette.success)
            status_lbl.text = f"{res['verdict']} ({res['risk_score']}/100, conf {res['confidence']})"
            app.refresh_current_screen()
        except CyberShieldError as exc:
            status_lbl.color = palette.danger
            status_lbl.text = exc.user_message

    card.add_widget(StyledButton("Analyze for Phishing Indicators", palette, variant="primary", on_press_cb=_inspect))
    body.add_widget(card)

    hist_card = CyberCard(palette, size_hint_y=None)
    hist_card.bind(minimum_height=hist_card.setter("height"))
    hist_card.add_widget(make_label(f"Recent Checks ({len(history)})", palette.text_primary, font_size_sp=16, bold=True))
    if not history:
        hist_card.add_widget(make_label("No URL or message checks yet.", palette.text_muted, font_size_sp=12))
    else:
        for h in history[:10]:
            score = int(h["risk_score"])
            c = palette.danger if score >= 60 else (palette.warning if score >= 30 else palette.success)
            row = BoxLayout(orientation="horizontal", spacing=dp(8), size_hint_y=None)
            row.bind(minimum_height=row.setter("height"))
            row.add_widget(StatusBadge(f"{score}/100", palette.surface_elevated, c))
            row.add_widget(make_label(f"{h['verdict']} · {h['indicator'][:60]}", palette.text_secondary, font_size_sp=12))
            hist_card.add_widget(row)
    body.add_widget(hist_card)

    scroll.add_widget(body)
    return scroll
