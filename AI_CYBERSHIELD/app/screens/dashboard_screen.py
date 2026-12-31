"""Main cybersecurity dashboard displaying real SQLite metrics across ALL 8 modules."""

from __future__ import annotations

from typing import TYPE_CHECKING

from kivy.metrics import dp
from kivy.uix.boxlayout import BoxLayout
from kivy.uix.gridlayout import GridLayout
from kivy.uix.scrollview import ScrollView
from kivy.uix.widget import Widget

from app.widgets.components import CyberCard, StatusBadge, StyledButton, make_label

if TYPE_CHECKING:
    from app.cybershield_app import CyberShieldApp


def _format_ts(iso_ts: str) -> str:
    return iso_ts.replace("T", " ")[:19] + " UTC" if iso_ts else "—"


def build_dashboard_screen(app: CyberShieldApp) -> Widget:
    palette = app.palette
    auth = app.current_auth
    if auth is None:
        return Widget()

    snapshot = app.ctx.dashboard.build_snapshot(auth.user, auth.settings)
    mc = snapshot.module_counts

    scroll = ScrollView(do_scroll_x=False)
    body = BoxLayout(orientation="vertical", padding=dp(16), spacing=dp(16), size_hint_y=None)
    body.bind(minimum_height=body.setter("height"))

    hero = CyberCard(palette, elevated=True, border_color=palette.primary, size_hint_y=None)
    hero.bind(minimum_height=hero.setter("height"))
    hero_top = BoxLayout(orientation="horizontal", size_hint_y=None, height=dp(28), spacing=dp(8))
    hero_top.add_widget(StatusBadge("ALL 8 MODULES ACTIVE", palette.primary, palette.on_primary))
    hero_top.add_widget(
        StatusBadge(
            f"POSTURE {snapshot.posture_score}%",
            palette.surface,
            palette.success if snapshot.posture_score >= 80 else palette.warning,
        )
    )
    hero_top.add_widget(Widget())
    hero.add_widget(hero_top)
    hero.add_widget(make_label(f"Welcome, {snapshot.user.full_name}", palette.text_primary, font_size_sp=22, bold=True))
    hero.add_widget(
        make_label(
            f"@{snapshot.user.username} · SQLite v{snapshot.schema_version} ({snapshot.journal_mode}) · "
            f"Vault: {app.ctx.vault.active_algorithm}",
            palette.text_secondary,
            font_size_sp=12,
        )
    )
    body.add_widget(hero)

    metrics_grid = GridLayout(cols=2, spacing=dp(12), size_hint_y=None)
    metrics_grid.bind(minimum_height=metrics_grid.setter("height"))
    scroll.bind(width=lambda *_: setattr(metrics_grid, "cols", 4 if scroll.width >= dp(760) else 2))

    stat_items = [
        ("Network Hosts", str(mc.get("hosts", 0)), palette.accent_info),
        ("Vulnerabilities", str(mc.get("vulnerabilities", 0)), palette.danger),
        ("Threat Logs", str(mc.get("threats", 0)), palette.warning),
        ("Phishing Checks", str(mc.get("phishing_checks", 0)), palette.primary),
        ("Privacy Items", str(mc.get("privacy_items", 0)), palette.accent_info),
        ("Investigations", str(mc.get("investigations", 0)), palette.primary),
        ("Open Alerts", str(mc.get("open_alerts", 0)), palette.danger),
        ("Vault Entries", str(mc.get("vault_items", 0)), palette.success),
    ]
    for label, value, accent in stat_items:
        stat_card = CyberCard(palette, padding=dp(12), spacing=dp(4), size_hint_y=None, height=dp(82))
        stat_card.add_widget(make_label(label, palette.text_secondary, font_size_sp=11))
        stat_card.add_widget(make_label(value, accent, font_size_sp=22, bold=True))
        metrics_grid.add_widget(stat_card)
    body.add_widget(metrics_grid)

    # Quick Actions
    quick_card = CyberCard(palette, size_hint_y=None)
    quick_card.bind(minimum_height=quick_card.setter("height"))
    quick_card.add_widget(make_label("Quick Launch Security Modules", palette.text_primary, font_size_sp=16, bold=True))
    qgrid = GridLayout(cols=2, spacing=dp(8), size_hint_y=None)
    qgrid.bind(minimum_height=qgrid.setter("height"))
    for route_id, label in (
        ("network", "Network Security"),
        ("threats", "AI Threat Engine"),
        ("vulnerabilities", "Vulnerability Scan"),
        ("phishing", "Phishing Detector"),
        ("privacy", "Privacy & Vault"),
        ("investigator", "Attack Investigator"),
        ("assistant", "AI Assistant"),
        ("ops", "Reports & Ops"),
    ):
        qgrid.add_widget(
            StyledButton(label, palette, variant="secondary", on_press_cb=lambda r=route_id: app.navigate_to(r))
        )
    quick_card.add_widget(qgrid)
    body.add_widget(quick_card)

    # Local Posture
    posture_card = CyberCard(palette, size_hint_y=None)
    posture_card.bind(minimum_height=posture_card.setter("height"))
    posture_card.add_widget(make_label("Account Security Posture", palette.text_primary, font_size_sp=16, bold=True))
    for check in snapshot.posture_checks:
        row = BoxLayout(orientation="horizontal", spacing=dp(10), size_hint_y=None)
        row.bind(minimum_height=row.setter("height"))
        bg = palette.success if check.status == "pass" else palette.warning
        row.add_widget(StatusBadge(check.status.upper(), bg, palette.on_primary))
        row.add_widget(make_label(f"{check.title}: {check.detail}", palette.text_secondary, font_size_sp=12))
        posture_card.add_widget(row)
    body.add_widget(posture_card)

    # Recent Audit Events
    audit_card = CyberCard(palette, size_hint_y=None)
    audit_card.bind(minimum_height=audit_card.setter("height"))
    audit_card.add_widget(make_label("Recent Security Audit Events", palette.text_primary, font_size_sp=16, bold=True))
    if not snapshot.recent_events:
        audit_card.add_widget(make_label("No audit events yet.", palette.text_muted, font_size_sp=12))
    else:
        for entry in snapshot.recent_events[:6]:
            sev_color = palette.danger if entry.severity == "CRITICAL" else (palette.warning if entry.severity == "WARNING" else palette.accent_info)
            audit_card.add_widget(make_label(f"[{entry.severity}] {entry.event_type} · {_format_ts(entry.created_at)}", sev_color, font_size_sp=11, bold=True))
            audit_card.add_widget(make_label(entry.summary, palette.text_secondary, font_size_sp=12))
    body.add_widget(audit_card)

    scroll.add_widget(body)
    return scroll
