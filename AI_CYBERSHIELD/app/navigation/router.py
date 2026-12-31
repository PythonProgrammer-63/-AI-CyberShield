"""Pure-Python ScreenRouter with auth guards, back stack, and all 8 active modules."""

from __future__ import annotations

from dataclasses import dataclass

from backend.exceptions import AuthorizationError


@dataclass(frozen=True)
class RouteSpec:
    route_id: str
    title: str
    requires_auth: bool
    phase: int
    show_in_sidebar: bool = False
    show_in_bottom_bar: bool = False


ROUTES: dict[str, RouteSpec] = {
    "login": RouteSpec("login", "Sign In", False, 1),
    "register": RouteSpec("register", "Create Account", False, 1),
    "dashboard": RouteSpec("dashboard", "Dashboard", True, 1, True, True),
    "network": RouteSpec("network", "Network", True, 2, True, True),
    "threats": RouteSpec("threats", "AI Threats", True, 3, True, True),
    "vulnerabilities": RouteSpec("vulnerabilities", "Vuln Scan", True, 3, True, False),
    "phishing": RouteSpec("phishing", "Phishing", True, 3, True, True),
    "privacy": RouteSpec("privacy", "Privacy", True, 4, True, False),
    "investigator": RouteSpec("investigator", "Investigator", True, 4, True, False),
    "assistant": RouteSpec("assistant", "AI Assistant", True, 5, True, False),
    "ops": RouteSpec("ops", "Reports & Ops", True, 5, True, False),
    "settings": RouteSpec("settings", "Settings", True, 1, True, True),
}


class ScreenRouter:
    """Tracks current screen, history stack, and enforces authentication guards."""

    def __init__(self, initial_route: str = "login") -> None:
        if initial_route not in ROUTES:
            raise ValueError(f"Unknown route '{initial_route}'.")
        self._current: str = initial_route
        self._history: list[str] = []

    @property
    def current_route(self) -> str:
        return self._current

    @property
    def nav_routes(self) -> tuple[RouteSpec, ...]:
        return tuple(spec for spec in ROUTES.values() if spec.show_in_sidebar)

    @property
    def mobile_routes(self) -> tuple[RouteSpec, ...]:
        return tuple(spec for spec in ROUTES.values() if spec.show_in_bottom_bar)

    @property
    def can_go_back(self) -> bool:
        return bool(self._history)

    def navigate(self, route_id: str, is_authenticated: bool, replace: bool = False) -> str:
        spec = ROUTES.get(route_id)
        if spec is None:
            raise ValueError(f"Unknown route '{route_id}'.")
        if spec.requires_auth and not is_authenticated:
            raise AuthorizationError("Authentication is required to open this screen.")
        if route_id == self._current:
            return self._current
        if not replace:
            self._history.append(self._current)
        self._current = route_id
        return self._current

    def go_back(self, is_authenticated: bool) -> str:
        while self._history:
            previous = self._history.pop()
            spec = ROUTES[previous]
            if spec.requires_auth and not is_authenticated:
                continue
            self._current = previous
            return self._current
        self._current = "dashboard" if is_authenticated else "login"
        return self._current

    def reset_to(self, route_id: str) -> str:
        if route_id not in ROUTES:
            raise ValueError(f"Unknown route '{route_id}'.")
        self._history.clear()
        self._current = route_id
        return self._current
