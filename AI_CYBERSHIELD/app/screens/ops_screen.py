"""Module 8: Reports & Automated Security Operations screen."""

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


def build_ops_screen(app: CyberShieldApp) -> Widget:
    palette = app.palette
    auth = app.current_auth
    if auth is None:
        return Widget()

    jobs = app.ctx.scheduler.list_jobs(auth.user.id)
    alerts = app.ctx.alerts.list_alerts(auth.user.id)

    scroll = ScrollView(do_scroll_x=False)
    body = BoxLayout(orientation="vertical", padding=dp(16), spacing=dp(14), size_hint_y=None)
    body.bind(minimum_height=body.setter("height"))

    body.add_widget(make_label("Reports & Security Automation", palette.text_primary, font_size_sp=22, bold=True))
    status_lbl = make_label("", palette.primary, font_size_sp=12)
    body.add_widget(status_lbl)

    # Export Reports
    rep_card = CyberCard(palette, size_hint_y=None)
    rep_card.bind(minimum_height=rep_card.setter("height"))
    rep_card.add_widget(make_label("Export Consolidated Security Report", palette.text_primary, font_size_sp=16, bold=True))
    rep_row = BoxLayout(orientation="horizontal", spacing=dp(8), size_hint_y=None, height=dp(48))

    def _export(fmt: str) -> None:
        path = app.ctx.reports.export_report(auth.user, fmt=fmt)
        status_lbl.color = palette.success
        status_lbl.text = f"Report saved: {path}"

    rep_row.add_widget(StyledButton("PDF", palette, variant="primary", on_press_cb=lambda: _export("pdf")))
    rep_row.add_widget(StyledButton("JSON", palette, variant="secondary", on_press_cb=lambda: _export("json")))
    rep_row.add_widget(StyledButton("TXT", palette, variant="secondary", on_press_cb=lambda: _export("txt")))
    rep_card.add_widget(rep_row)
    body.add_widget(rep_card)

    # Scheduled Checks
    job_card = CyberCard(palette, size_hint_y=None)
    job_card.bind(minimum_height=job_card.setter("height"))
    job_card.add_widget(make_label("Scheduled Security Checks", palette.text_primary, font_size_sp=16, bold=True))
    name_input = CyberTextInput(palette, hint="Job name (e.g. Daily Vulnerability Check)")
    job_card.add_widget(name_input)

    def _add_job(check_type: str) -> None:
        try:
            app.ctx.scheduler.add_job(auth.user.id, name_input.text or check_type, check_type, interval_minutes=60)
            status_lbl.color = palette.success
            status_lbl.text = f"Scheduled '{check_type}' review job."
            app.refresh_current_screen()
        except CyberShieldError as exc:
            status_lbl.color = palette.danger
            status_lbl.text = exc.user_message

    add_row = BoxLayout(orientation="horizontal", spacing=dp(8), size_hint_y=None, height=dp(48))
    add_row.add_widget(StyledButton("+ Vuln Check", palette, variant="secondary", on_press_cb=lambda: _add_job("vulnerability_summary")))
    add_row.add_widget(StyledButton("+ Privacy Check", palette, variant="secondary", on_press_cb=lambda: _add_job("privacy_exposure_check")))
    job_card.add_widget(add_row)

    for job in jobs[:6]:
        row = BoxLayout(orientation="horizontal", spacing=dp(8), size_hint_y=None, height=dp(48))
        row.add_widget(make_label(f"{job['name']} ({job['interval_minutes']}m)", palette.text_secondary, font_size_sp=12))
        row.add_widget(
            StyledButton(
                "Run Now",
                palette,
                variant="primary",
                size_hint_x=None,
                width=dp(110),
                on_press_cb=lambda j=job: (app.ctx.scheduler.run_job_now(auth.user.id, j), app.refresh_current_screen()),
            )
        )
        job_card.add_widget(row)
    body.add_widget(job_card)

    # Alert Queue with confirmation gate
    alert_card = CyberCard(palette, size_hint_y=None)
    alert_card.bind(minimum_height=alert_card.setter("height"))
    alert_card.add_widget(make_label(f"Security Alerts ({len(alerts)})", palette.text_primary, font_size_sp=16, bold=True))
    if not alerts:
        alert_card.add_widget(make_label("No alerts raised yet.", palette.text_muted, font_size_sp=12))
    else:
        for alert in alerts[:8]:
            row = BoxLayout(orientation="horizontal", spacing=dp(8), size_hint_y=None, height=dp(48))
            row.add_widget(StatusBadge(str(alert["status"]).upper(), palette.surface_elevated, palette.warning if alert["status"] == "open" else palette.success))
            row.add_widget(make_label(str(alert["title"]), palette.text_secondary, font_size_sp=12))
            if alert["status"] != "resolved":
                row.add_widget(
                    StyledButton(
                        "Confirm & Close",
                        palette,
                        variant="secondary",
                        size_hint_x=None,
                        width=dp(140),
                        on_press_cb=lambda aid=int(alert["id"]): (
                            app.ctx.alerts.resolve_with_confirmation(auth.user.id, aid, user_confirmed=True),
                            app.refresh_current_screen(),
                        ),
                    )
                )
            alert_card.add_widget(row)
    body.add_widget(alert_card)

    scroll.add_widget(body)
    return scroll
