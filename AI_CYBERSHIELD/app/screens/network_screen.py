"""Module 2: Network Security screen (local env, authorized TCP check, Nmap import, inventory)."""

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


def build_network_screen(app: CyberShieldApp) -> Widget:
    palette = app.palette
    auth = app.current_auth
    if auth is None:
        return Widget()

    env = app.ctx.network.get_local_environment()
    hosts = app.ctx.network.list_inventory(auth.user.id)

    scroll = ScrollView(do_scroll_x=False)
    body = BoxLayout(orientation="vertical", padding=dp(16), spacing=dp(14), size_hint_y=None)
    body.bind(minimum_height=body.setter("height"))

    body.add_widget(make_label("Network Security", palette.text_primary, font_size_sp=22, bold=True))
    env_card = CyberCard(palette, elevated=True, size_hint_y=None)
    env_card.bind(minimum_height=env_card.setter("height"))
    env_card.add_widget(
        make_label(
            f"Host: {env.hostname} ({env.local_ip}) · {env.platform_name} · "
            f"Nmap CLI: {'Yes' if env.nmap_installed else 'No'} · psutil: {'Yes' if env.psutil_available else 'No'}",
            palette.text_secondary,
            font_size_sp=12,
        )
    )
    env_card.add_widget(make_label(env.android_sandbox_note, palette.text_muted, font_size_sp=11))
    body.add_widget(env_card)

    status_lbl = make_label("", palette.primary, font_size_sp=12)
    body.add_widget(status_lbl)

    # Authorized TCP check card
    scan_card = CyberCard(palette, size_hint_y=None)
    scan_card.bind(minimum_height=scan_card.setter("height"))
    scan_card.add_widget(make_label("Authorized Lab Host Check", palette.text_primary, font_size_sp=16, bold=True))
    target_input = CyberTextInput(palette, hint="Loopback or private lab IP (e.g. 127.0.0.1)")
    target_input.text = "127.0.0.1"
    scan_card.add_widget(target_input)

    auth_row = BoxLayout(orientation="horizontal", size_hint_y=None, height=dp(48), spacing=dp(8))
    auth_row.add_widget(make_label("I confirm I own or am authorized to scan this host", palette.text_secondary, font_size_sp=12))
    auth_switch = Switch(active=False, size_hint_x=None, width=dp(72))
    auth_row.add_widget(auth_switch)
    scan_card.add_widget(auth_row)

    def _run_check() -> None:
        try:
            res = app.ctx.network.scan_authorized_host_ports(
                auth.user.id, target_input.text, authorized=auth_switch.active
            )
            status_lbl.color = palette.success
            status_lbl.text = f"Checked {res['ip_address']}: open ports = {res['open_ports'] or 'None'}"
            app.refresh_current_screen()
        except CyberShieldError as exc:
            status_lbl.color = palette.danger
            status_lbl.text = exc.user_message

    scan_card.add_widget(StyledButton("Run Authorized TCP Check", palette, variant="primary", on_press_cb=_run_check))
    body.add_widget(scan_card)

    # Nmap XML / Text Import
    nmap_card = CyberCard(palette, size_hint_y=None)
    nmap_card.bind(minimum_height=nmap_card.setter("height"))
    nmap_card.add_widget(make_label("Import Nmap XML or Text Output", palette.text_primary, font_size_sp=16, bold=True))
    nmap_input = CyberTextInput(palette, hint="Paste Nmap stdout or XML output", multiline=True, height=dp(110))
    nmap_card.add_widget(nmap_input)

    def _import_nmap() -> None:
        try:
            res = app.ctx.network.import_nmap_results(auth.user.id, nmap_input.text)
            status_lbl.color = palette.success
            status_lbl.text = f"Imported {res['hosts_imported']} host(s) into inventory."
            app.refresh_current_screen()
        except CyberShieldError as exc:
            status_lbl.color = palette.danger
            status_lbl.text = exc.user_message

    nmap_card.add_widget(StyledButton("Parse & Import Nmap Output", palette, variant="secondary", on_press_cb=_import_nmap))
    body.add_widget(nmap_card)

    # Inventory
    inv_card = CyberCard(palette, size_hint_y=None)
    inv_card.bind(minimum_height=inv_card.setter("height"))
    inv_card.add_widget(make_label(f"Network Inventory ({len(hosts)})", palette.text_primary, font_size_sp=16, bold=True))
    if not hosts:
        inv_card.add_widget(make_label("No hosts recorded yet. Run an authorized check or import Nmap output.", palette.text_muted, font_size_sp=12))
    else:
        for h in hosts[:12]:
            row = BoxLayout(orientation="horizontal", spacing=dp(8), size_hint_y=None)
            row.bind(minimum_height=row.setter("height"))
            row.add_widget(StatusBadge(str(h["status"]).upper(), palette.surface_elevated, palette.primary))
            row.add_widget(
                make_label(
                    f"{h['ip_address']} ({h['hostname']}) · MAC: {h['mac_address']} · Ports: {h['open_ports']}",
                    palette.text_secondary,
                    font_size_sp=12,
                )
            )
            inv_card.add_widget(row)
    body.add_widget(inv_card)

    scroll.add_widget(body)
    return scroll
