"""Module 4: Privacy Protection Center & Encrypted Vault screen."""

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


def build_privacy_screen(app: CyberShieldApp) -> Widget:
    palette = app.palette
    auth = app.current_auth
    if auth is None:
        return Widget()

    items = app.ctx.privacy.list_items(auth.user.id)
    vault_keys = app.ctx.vault.list_keys(auth.user.id)
    priv_score = app.ctx.privacy.overall_privacy_score(auth.user.id)

    scroll = ScrollView(do_scroll_x=False)
    body = BoxLayout(orientation="vertical", padding=dp(16), spacing=dp(14), size_hint_y=None)
    body.bind(minimum_height=body.setter("height"))

    top = BoxLayout(orientation="horizontal", size_hint_y=None, height=dp(34), spacing=dp(8))
    top.add_widget(make_label("Privacy & Encrypted Vault", palette.text_primary, font_size_sp=22, bold=True))
    top.add_widget(StatusBadge(f"SCORE {priv_score}%", palette.surface_elevated, palette.primary))
    body.add_widget(top)

    status_lbl = make_label("", palette.primary, font_size_sp=12)
    body.add_widget(status_lbl)

    # Permission & Data Inventory Audit
    inv_card = CyberCard(palette, size_hint_y=None)
    inv_card.bind(minimum_height=inv_card.setter("height"))
    inv_card.add_widget(make_label("Audit App Permissions / Data Source", palette.text_primary, font_size_sp=16, bold=True))
    app_input = CyberTextInput(palette, hint="App or service name (e.g. Flashlight App)")
    cat_input = CyberTextInput(palette, hint="Category (e.g. Mobile App, Banking, Social)")
    perms_input = CyberTextInput(palette, hint="Permissions comma-separated (e.g. READ_SMS, ACCESS_FINE_LOCATION)")
    inv_card.add_widget(app_input)
    inv_card.add_widget(cat_input)
    inv_card.add_widget(perms_input)

    def _audit() -> None:
        entry = app.ctx.privacy.add_and_audit(
            user_id=auth.user.id,
            data_category=cat_input.text or "General",
            service_or_app=app_input.text or "Unnamed App",
            sensitivity="high",
            raw_permissions=perms_input.text,
        )
        status_lbl.color = palette.warning if entry["risk_score"] >= 45 else palette.success
        status_lbl.text = f"{entry['service_or_app']}: {entry['risk_level']} ({entry['risk_score']}/100)"
        app.refresh_current_screen()

    inv_card.add_widget(StyledButton("Audit & Save to Inventory", palette, variant="primary", on_press_cb=_audit))
    for item in items[:6]:
        inv_card.add_widget(
            make_label(
                f"[{item['risk_level']} {item['risk_score']}] {item['service_or_app']} — {item['recommendation']}",
                palette.text_secondary,
                font_size_sp=12,
            )
        )
    body.add_widget(inv_card)

    # Encrypted Vault
    vault_card = CyberCard(palette, size_hint_y=None)
    vault_card.bind(minimum_height=vault_card.setter("height"))
    vault_card.add_widget(
        make_label(f"Encrypted Vault ({app.ctx.vault.active_algorithm})", palette.text_primary, font_size_sp=16, bold=True)
    )
    v_key = CyberTextInput(palette, hint="Entry key (e.g. wifi_recovery_note)")
    v_val = CyberTextInput(palette, hint="Secret note (encrypted before saving)")
    v_pass = CyberTextInput(palette, hint="Vault passphrase (min 6 chars)", password=True)
    vault_card.add_widget(v_key)
    vault_card.add_widget(v_val)
    vault_card.add_widget(v_pass)

    def _save_secret() -> None:
        try:
            algo = app.ctx.vault.put(auth.user.id, v_key.text, v_val.text, v_pass.text)
            v_val.text = ""
            status_lbl.color = palette.success
            status_lbl.text = f"Encrypted & stored '{v_key.text}' using {algo}."
            app.refresh_current_screen()
        except CyberShieldError as exc:
            status_lbl.color = palette.danger
            status_lbl.text = exc.user_message

    def _read_secret() -> None:
        try:
            plaintext = app.ctx.vault.get(auth.user.id, v_key.text, v_pass.text)
            status_lbl.color = palette.primary
            status_lbl.text = f"Decrypted '{v_key.text}': {plaintext}"
        except CyberShieldError as exc:
            status_lbl.color = palette.danger
            status_lbl.text = exc.user_message

    btn_row = BoxLayout(orientation="horizontal", spacing=dp(8), size_hint_y=None, height=dp(48))
    btn_row.add_widget(StyledButton("Encrypt & Save", palette, variant="primary", on_press_cb=_save_secret))
    btn_row.add_widget(StyledButton("Decrypt Entry", palette, variant="secondary", on_press_cb=_read_secret))
    vault_card.add_widget(btn_row)
    vault_card.add_widget(
        make_label(
            f"Stored keys: {', '.join(k['item_key'] for k in vault_keys) if vault_keys else 'None'}",
            palette.text_muted,
            font_size_sp=11,
        )
    )
    body.add_widget(vault_card)

    scroll.add_widget(body)
    return scroll
