"""Module 3: AI Vulnerability Assessment screen (CVE correlation + static code review)."""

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


def build_vulnerabilities_screen(app: CyberShieldApp) -> Widget:
    palette = app.palette
    auth = app.current_auth
    if auth is None:
        return Widget()

    findings = app.ctx.vulnerabilities.list_findings(auth.user.id)
    scroll = ScrollView(do_scroll_x=False)
    body = BoxLayout(orientation="vertical", padding=dp(16), spacing=dp(14), size_hint_y=None)
    body.bind(minimum_height=body.setter("height"))

    body.add_widget(make_label("Vulnerability Assessment", palette.text_primary, font_size_sp=22, bold=True))
    body.add_widget(make_label("Passive authorized review only — no automatic exploitation.", palette.text_muted, font_size_sp=12))
    status_lbl = make_label("", palette.primary, font_size_sp=12)
    body.add_widget(status_lbl)

    code_card = CyberCard(palette, size_hint_y=None)
    code_card.bind(minimum_height=code_card.setter("height"))
    code_card.add_widget(make_label("Review Python Source Code or Config", palette.text_primary, font_size_sp=16, bold=True))
    code_input = CyberTextInput(palette, hint="Paste Python code or config snippet...", multiline=True, height=dp(110))
    code_card.add_widget(code_input)

    def _scan_code() -> None:
        res = app.ctx.vulnerabilities.review_source_code(auth.user.id, code_input.text)
        res += app.ctx.vulnerabilities.audit_config_text(auth.user.id, code_input.text)
        status_lbl.color = palette.warning if res else palette.success
        status_lbl.text = f"Found {len(res)} potential issue(s)."
        app.refresh_current_screen()

    code_card.add_widget(StyledButton("Run Static Security Review", palette, variant="primary", on_press_cb=_scan_code))
    body.add_widget(code_card)

    nmap_card = CyberCard(palette, size_hint_y=None)
    nmap_card.bind(minimum_height=nmap_card.setter("height"))
    nmap_card.add_widget(make_label("Correlate Nmap Output with CVEs", palette.text_primary, font_size_sp=16, bold=True))
    nmap_input = CyberTextInput(palette, hint="Paste Nmap XML or stdout...", multiline=True, height=dp(100))
    nmap_card.add_widget(nmap_input)

    def _scan_nmap() -> None:
        try:
            res = app.ctx.vulnerabilities.analyze_nmap_output(auth.user.id, nmap_input.text)
            status_lbl.color = palette.warning if res else palette.success
            status_lbl.text = f"Matched {len(res)} CVE/service exposure finding(s)."
            app.refresh_current_screen()
        except CyberShieldError as exc:
            status_lbl.color = palette.danger
            status_lbl.text = exc.user_message

    nmap_card.add_widget(StyledButton("Analyze Services for CVEs", palette, variant="secondary", on_press_cb=_scan_nmap))
    body.add_widget(nmap_card)

    list_card = CyberCard(palette, size_hint_y=None)
    list_card.bind(minimum_height=list_card.setter("height"))
    list_card.add_widget(make_label(f"Saved Findings ({len(findings)})", palette.text_primary, font_size_sp=16, bold=True))
    if not findings:
        list_card.add_widget(make_label("No findings saved yet.", palette.text_muted, font_size_sp=12))
    else:
        for f in findings[:12]:
            sev = str(f["severity"])
            fg = palette.danger if sev == "CRITICAL" else (palette.warning if sev in {"HIGH", "MEDIUM"} else palette.accent_info)
            list_card.add_widget(
                make_label(f"[{sev}] {f['target']} — {f['title']} ({f['cve_id'] or 'Config'})", fg, font_size_sp=12, bold=True)
            )
            list_card.add_widget(make_label(f"Fix: {f['remediation']}", palette.text_secondary, font_size_sp=11))
    body.add_widget(list_card)

    scroll.add_widget(body)
    return scroll
