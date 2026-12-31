"""Module 6: Private AI Cyber Assistant screen."""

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


def build_assistant_screen(app: CyberShieldApp) -> Widget:
    palette = app.palette
    auth = app.current_auth
    if auth is None:
        return Widget()

    messages = app.ctx.assistant.list_messages(auth.user.id)
    scroll = ScrollView(do_scroll_x=False)
    body = BoxLayout(orientation="vertical", padding=dp(16), spacing=dp(14), size_hint_y=None)
    body.bind(minimum_height=body.setter("height"))

    head = BoxLayout(orientation="horizontal", size_hint_y=None, height=dp(32), spacing=dp(8))
    head.add_widget(make_label("Private AI Cyber Assistant", palette.text_primary, font_size_sp=22, bold=True))
    head.add_widget(StatusBadge("INJECTION SHIELD", palette.surface_elevated, palette.primary))
    body.add_widget(head)
    body.add_widget(make_label(app.ctx.assistant.get_voice_status(), palette.text_muted, font_size_sp=11))

    status_lbl = make_label("", palette.primary, font_size_sp=12)
    body.add_widget(status_lbl)

    ask_card = CyberCard(palette, size_hint_y=None)
    ask_card.bind(minimum_height=ask_card.setter("height"))
    prompt_input = CyberTextInput(palette, hint="Ask about Nmap, CVEs, phishing, privacy, logs...")
    doc_input = CyberTextInput(palette, hint="Optional untrusted document snippet to analyze", multiline=True, height=dp(84))
    ask_card.add_widget(prompt_input)
    ask_card.add_widget(doc_input)

    def _ask() -> None:
        try:
            res = app.ctx.assistant.ask(auth.user.id, prompt_input.text, untrusted_document=doc_input.text)
            status_lbl.color = palette.warning if res.prompt_injection_flagged else palette.success
            status_lbl.text = f"Answered via {res.backend_used}" + (" (prompt-injection flagged)" if res.prompt_injection_flagged else "")
            prompt_input.text = ""
            app.refresh_current_screen()
        except CyberShieldError as exc:
            status_lbl.color = palette.danger
            status_lbl.text = exc.user_message

    ask_card.add_widget(StyledButton("Ask Assistant", palette, variant="primary", on_press_cb=_ask))
    body.add_widget(ask_card)

    chat_card = CyberCard(palette, size_hint_y=None)
    chat_card.bind(minimum_height=chat_card.setter("height"))
    chat_card.add_widget(make_label("Conversation History", palette.text_primary, font_size_sp=16, bold=True))
    if not messages:
        chat_card.add_widget(make_label("Ask a question to start a private offline thread.", palette.text_muted, font_size_sp=12))
    else:
        for msg in messages[-10:]:
            who = "YOU" if msg["role"] == "user" else "CYBERSHIELD AI"
            c = palette.accent_info if msg["role"] == "user" else palette.primary
            chat_card.add_widget(make_label(who, c, font_size_sp=11, bold=True))
            chat_card.add_widget(make_label(str(msg["content"]), palette.text_secondary, font_size_sp=12))
    body.add_widget(chat_card)

    scroll.add_widget(body)
    return scroll
