"""Main Kivy application shell wiring all 8 AI CyberShield modules with responsive nav."""

from __future__ import annotations

from kivy.app import App
from kivy.core.window import Window
from kivy.graphics import Color, Rectangle
from kivy.metrics import dp
from kivy.uix.boxlayout import BoxLayout
from kivy.uix.scrollview import ScrollView
from kivy.uix.widget import Widget

from app.navigation.router import ROUTES, ScreenRouter
from app.screens.assistant_screen import build_assistant_screen
from app.screens.dashboard_screen import build_dashboard_screen
from app.screens.investigator_screen import build_investigator_screen
from app.screens.login_screen import build_login_screen
from app.screens.network_screen import build_network_screen
from app.screens.ops_screen import build_ops_screen
from app.screens.phishing_screen import build_phishing_screen
from app.screens.privacy_screen import build_privacy_screen
from app.screens.register_screen import build_register_screen
from app.screens.settings_screen import build_settings_screen
from app.screens.threats_screen import build_threats_screen
from app.screens.vulnerabilities_screen import build_vulnerabilities_screen
from app.theme.palette import CyberPalette, get_palette
from app.widgets.components import StatusBadge, StyledButton, make_label
from backend.authentication.auth_service import AuthResult
from backend.database.models import UserSettings
from backend.exceptions import AuthenticationError, AuthorizationError
from backend.services.app_context import AppContext, configure_logging, create_app_context

DESKTOP_BREAKPOINT_DP = 880


class CyberShieldApp(App):
    """Complete pure-Python responsive Kivy application for AI CyberShield."""

    def __init__(self, ctx: AppContext | None = None, **kwargs) -> None:
        super().__init__(**kwargs)
        self.title = "AI CyberShield"
        self.ctx = ctx or create_app_context()
        configure_logging(self.ctx.config)
        self.router = ScreenRouter(initial_route="login")
        self.current_auth: AuthResult | None = None
        self.palette: CyberPalette = get_palette(self.ctx.config.default_theme_mode)
        self._root_box: BoxLayout | None = None
        self._last_layout_mode: str = ""

    def build(self) -> Widget:
        Window.minimum_width = 360
        Window.minimum_height = 600
        Window.bind(on_resize=self._handle_resize)
        self._root_box = BoxLayout(orientation="vertical")
        self._render()
        return self._root_box

    def on_stop(self) -> None:
        self.ctx.close()

    def _is_authenticated(self) -> bool:
        if self.current_auth is None:
            return False
        try:
            self.current_auth = self.ctx.auth.validate_session(self.current_auth.raw_token, extend=True)
            return True
        except AuthenticationError:
            self.current_auth = None
            return False

    def on_authenticated(self, auth_result: AuthResult) -> None:
        self.current_auth = auth_result
        self.palette = get_palette(auth_result.settings.theme_mode)
        self.router.reset_to("dashboard")
        self._render()

    def apply_settings_update(self, updated: UserSettings) -> None:
        if self.current_auth is not None:
            self.current_auth = AuthResult(
                user=self.current_auth.user,
                session=self.current_auth.session,
                raw_token=self.current_auth.raw_token,
                settings=updated,
            )
        self.palette = get_palette(updated.theme_mode)
        self._render()

    def logout_user(self) -> None:
        if self.current_auth is not None:
            self.ctx.auth.logout(self.current_auth.raw_token)
        self.current_auth = None
        self.palette = get_palette(self.ctx.config.default_theme_mode)
        self.router.reset_to("login")
        self._render()

    def navigate_to(self, route_id: str, replace: bool = False) -> None:
        is_auth = self._is_authenticated()
        try:
            self.router.navigate(route_id, is_authenticated=is_auth, replace=replace)
        except AuthorizationError:
            self.router.reset_to("login")
        self._render()

    def refresh_current_screen(self) -> None:
        self._is_authenticated()
        self._render()

    def _handle_resize(self, *_: object) -> None:
        mode = "desktop" if Window.width >= dp(DESKTOP_BREAKPOINT_DP) else "mobile"
        if mode != self._last_layout_mode:
            self._render()

    def _paint_background(self, widget: Widget) -> None:
        widget.canvas.before.clear()
        with widget.canvas.before:
            Color(*self.palette.background)
            rect = Rectangle(pos=widget.pos, size=widget.size)
        widget.bind(pos=lambda *_: setattr(rect, "pos", widget.pos), size=lambda *_: setattr(rect, "size", widget.size))

    def _render(self) -> None:
        if self._root_box is None:
            return
        self._root_box.clear_widgets()
        self._paint_background(self._root_box)

        route = self.router.current_route
        is_desktop = Window.width >= dp(DESKTOP_BREAKPOINT_DP)
        self._last_layout_mode = "desktop" if is_desktop else "mobile"

        if route == "login":
            self._root_box.add_widget(build_login_screen(self))
            return
        if route == "register":
            self._root_box.add_widget(build_register_screen(self))
            return
        if not self._is_authenticated():
            self.router.reset_to("login")
            self._root_box.add_widget(build_login_screen(self))
            return

        content = self._build_screen_content(route)
        if is_desktop:
            shell = BoxLayout(orientation="horizontal")
            shell.add_widget(self._build_sidebar(route))
            shell.add_widget(content)
            self._root_box.add_widget(shell)
        else:
            shell = BoxLayout(orientation="vertical")
            shell.add_widget(self._build_mobile_topbar(route))
            shell.add_widget(content)
            shell.add_widget(self._build_bottom_nav(route))
            self._root_box.add_widget(shell)

    def _build_screen_content(self, route: str) -> Widget:
        builders = {
            "dashboard": build_dashboard_screen,
            "network": build_network_screen,
            "threats": build_threats_screen,
            "vulnerabilities": build_vulnerabilities_screen,
            "phishing": build_phishing_screen,
            "privacy": build_privacy_screen,
            "investigator": build_investigator_screen,
            "assistant": build_assistant_screen,
            "ops": build_ops_screen,
            "settings": build_settings_screen,
        }
        builder = builders.get(route, build_dashboard_screen)
        return builder(self)

    def _build_sidebar(self, active_route: str) -> Widget:
        outer = BoxLayout(orientation="vertical", size_hint_x=None, width=dp(220))
        with outer.canvas.before:
            Color(*self.palette.surface)
            rect = Rectangle(pos=outer.pos, size=outer.size)
        outer.bind(pos=lambda *_: setattr(rect, "pos", outer.pos), size=lambda *_: setattr(rect, "size", outer.size))

        header = BoxLayout(orientation="vertical", padding=[dp(14), dp(14), dp(14), dp(6)], spacing=dp(6), size_hint_y=None)
        header.bind(minimum_height=header.setter("height"))
        header.add_widget(make_label("AI CyberShield", self.palette.primary, font_size_sp=18, bold=True))
        header.add_widget(StatusBadge("v1.0 FULL SUITE", self.palette.surface_elevated, self.palette.text_secondary))
        outer.add_widget(header)

        nav_scroll = ScrollView(do_scroll_x=False)
        nav_box = BoxLayout(orientation="vertical", padding=dp(12), spacing=dp(8), size_hint_y=None)
        nav_box.bind(minimum_height=nav_box.setter("height"))
        for spec in self.router.nav_routes:
            variant = "primary" if spec.route_id == active_route else "secondary"
            nav_box.add_widget(
                StyledButton(spec.title, self.palette, variant=variant, on_press_cb=lambda r=spec.route_id: self.navigate_to(r))
            )
        nav_scroll.add_widget(nav_box)
        outer.add_widget(nav_scroll)

        footer = BoxLayout(orientation="vertical", padding=dp(12), size_hint_y=None, height=dp(72))
        footer.add_widget(StyledButton("Sign Out", self.palette, variant="danger", on_press_cb=self.logout_user))
        outer.add_widget(footer)
        return outer

    def _build_mobile_topbar(self, active_route: str) -> Widget:
        spec = ROUTES[active_route]
        bar = BoxLayout(orientation="horizontal", padding=[dp(16), dp(8), dp(16), dp(8)], spacing=dp(8), size_hint_y=None, height=dp(56))
        with bar.canvas.before:
            Color(*self.palette.surface)
            rect = Rectangle(pos=bar.pos, size=bar.size)
        bar.bind(pos=lambda *_: setattr(rect, "pos", bar.pos), size=lambda *_: setattr(rect, "size", bar.size))
        bar.add_widget(make_label(f"AI CyberShield · {spec.title}", self.palette.text_primary, font_size_sp=15, bold=True))
        return bar

    def _build_bottom_nav(self, active_route: str) -> Widget:
        nav = BoxLayout(orientation="horizontal", padding=dp(6), spacing=dp(6), size_hint_y=None, height=dp(60))
        with nav.canvas.before:
            Color(*self.palette.surface)
            rect = Rectangle(pos=nav.pos, size=nav.size)
        nav.bind(pos=lambda *_: setattr(rect, "pos", nav.pos), size=lambda *_: setattr(rect, "size", nav.size))
        for spec in self.router.mobile_routes:
            variant = "primary" if spec.route_id == active_route else "secondary"
            nav.add_widget(
                StyledButton(spec.title.split()[0], self.palette, variant=variant, on_press_cb=lambda r=spec.route_id: self.navigate_to(r))
            )
        return nav
