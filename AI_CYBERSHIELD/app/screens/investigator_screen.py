"""Module 7: Cyber Attack Investigator screen."""

from __future__ import annotations

from typing import TYPE_CHECKING

from kivy.metrics import dp
from kivy.uix.boxlayout import BoxLayout
from kivy.uix.scrollview import ScrollView
from kivy.uix.widget import Widget

from app.widgets.components import CyberCard, CyberTextInput, StyledButton, make_label
from backend.exceptions import CyberShieldError
from security_modules.attack_investigator import IDENTITY_DISCLAIMER

if TYPE_CHECKING:
    from app.cybershield_app import CyberShieldApp


def build_investigator_screen(app: CyberShieldApp) -> Widget:
    palette = app.palette
    auth = app.current_auth
    if auth is None:
        return Widget()

    investigations = app.ctx.investigator.list_investigations(auth.user.id)
    scroll = ScrollView(do_scroll_x=False)
    body = BoxLayout(orientation="vertical", padding=dp(16), spacing=dp(14), size_hint_y=None)
    body.bind(minimum_height=body.setter("height"))

    body.add_widget(make_label("Cyber Attack Investigator", palette.text_primary, font_size_sp=22, bold=True))
    body.add_widget(make_label(IDENTITY_DISCLAIMER, palette.warning, font_size_sp=11))
    status_lbl = make_label("", palette.primary, font_size_sp=12)
    body.add_widget(status_lbl)

    card = CyberCard(palette, size_hint_y=None)
    card.bind(minimum_height=card.setter("height"))
    card.add_widget(make_label("Investigate Firewall / Server Logs", palette.text_primary, font_size_sp=16, bold=True))
    title_input = CyberTextInput(palette, hint="Investigation title (e.g. Weekend SSH Spike)")
    logs_input = CyberTextInput(palette, hint="Paste firewall, syslog, or web server logs...", multiline=True, height=dp(120))
    watch_input = CyberTextInput(palette, hint="Optional watchlist IOCs comma-separated")
    card.add_widget(title_input)
    card.add_widget(logs_input)
    card.add_widget(watch_input)

    def _run_inv() -> None:
        try:
            watch = {x.strip() for x in watch_input.text.split(",") if x.strip()}
            report = app.ctx.investigator.investigate_logs(
                user_id=auth.user.id,
                title=title_input.text or "Log Investigation",
                raw_logs=logs_input.text,
                local_ioc_watchlist=watch,
            )
            status_lbl.color = palette.success
            status_lbl.text = (
                f"Extracted {len(report.iocs['ips'])} IP(s), {len(report.iocs['domains'])} domain(s), "
                f"{len(report.intelligence_matches)} match(es)."
            )
            app.refresh_current_screen()
        except CyberShieldError as exc:
            status_lbl.color = palette.danger
            status_lbl.text = exc.user_message

    card.add_widget(StyledButton("Extract IOCs & Build Timeline", palette, variant="primary", on_press_cb=_run_inv))
    body.add_widget(card)

    hist_card = CyberCard(palette, size_hint_y=None)
    hist_card.bind(minimum_height=hist_card.setter("height"))
    hist_card.add_widget(make_label(f"Saved Investigations ({len(investigations)})", palette.text_primary, font_size_sp=16, bold=True))
    if not investigations:
        hist_card.add_widget(make_label("No investigations yet.", palette.text_muted, font_size_sp=12))
    else:
        for inv in investigations[:5]:
            findings = inv["findings"]
            hist_card.add_widget(make_label(str(inv["title"]), palette.text_primary, font_size_sp=14, bold=True))
            for fact in findings.get("observed_facts", [])[:2]:
                hist_card.add_widget(make_label(f"Fact: {fact}", palette.accent_info, font_size_sp=11))
            for match in findings.get("intelligence_matches", [])[:2]:
                hist_card.add_widget(make_label(f"Intel Match: {match}", palette.danger, font_size_sp=11))
            for hyp in findings.get("hypotheses", [])[:2]:
                hist_card.add_widget(make_label(hyp, palette.text_secondary, font_size_sp=11))
    body.add_widget(hist_card)

    scroll.add_widget(body)
    return scroll
