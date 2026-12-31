"""Personal data inventory and Android permission risk scoring helpers."""

from __future__ import annotations

from dataclasses import dataclass

PERMISSION_WEIGHTS: dict[str, tuple[int, str]] = {
    "READ_SMS": (30, "Can read incoming SMS messages including one-time passcodes."),
    "RECEIVE_SMS": (25, "Can intercept incoming SMS messages."),
    "READ_CALL_LOG": (25, "Exposes phone call history and contacts."),
    "ACCESS_BACKGROUND_LOCATION": (28, "Tracks location continuously even when the app is closed."),
    "ACCESS_FINE_LOCATION": (18, "Accesses precise GPS location."),
    "RECORD_AUDIO": (22, "Can record microphone audio."),
    "CAMERA": (16, "Can capture photos and video."),
    "READ_CONTACTS": (18, "Reads address book contacts."),
    "SYSTEM_ALERT_WINDOW": (24, "Can draw overlays over other apps (phishing overlay risk)."),
    "BIND_ACCESSIBILITY_SERVICE": (35, "Powerful screen-reading/control capability abused by spyware."),
    "QUERY_ALL_PACKAGES": (16, "Can enumerate installed apps for profiling."),
    "READ_MEDIA_IMAGES": (12, "Can inspect device photos."),
    "INTERNET": (4, "Standard network connectivity."),
    "ACCESS_NETWORK_STATE": (2, "Checks whether a network is available."),
    "POST_NOTIFICATIONS": (3, "Displays app notifications."),
}


@dataclass(frozen=True)
class PermissionRiskReport:
    """Explainable privacy risk breakdown for an app or personal data source."""

    service_or_app: str
    normalized_permissions: tuple[str, ...]
    flagged_permissions: tuple[tuple[str, int, str], ...]
    risk_score: int
    risk_level: str
    recommendation: str


def normalize_permissions(raw_permissions: list[str] | str) -> list[str]:
    if isinstance(raw_permissions, str):
        tokens = [tok.strip() for tok in raw_permissions.replace("\n", ",").split(",")]
    else:
        tokens = [str(tok).strip() for tok in raw_permissions]
    cleaned: list[str] = []
    for tok in tokens:
        if not tok:
            continue
        short = tok.split(".")[-1].upper()
        if short not in cleaned:
            cleaned.append(short)
    return cleaned


def audit_permissions(
    service_or_app: str,
    raw_permissions: list[str] | str,
    sensitivity: str = "medium",
) -> PermissionRiskReport:
    perms = normalize_permissions(raw_permissions)
    flagged: list[tuple[str, int, str]] = []
    score = 0

    for perm in perms:
        if perm in PERMISSION_WEIGHTS:
            weight, reason = PERMISSION_WEIGHTS[perm]
            score += weight
            if weight >= 12:
                flagged.append((perm, weight, reason))
        else:
            score += 4

    sens_boost = {"low": 0, "medium": 8, "high": 18, "critical": 28}.get(sensitivity.lower(), 8)
    score = min(100, score + sens_boost)

    if {"READ_SMS", "BIND_ACCESSIBILITY_SERVICE"}.issubset(set(perms)):
        score = min(100, score + 15)

    if score >= 70:
        level = "CRITICAL"
    elif score >= 45:
        level = "HIGH"
    elif score >= 25:
        level = "MEDIUM"
    else:
        level = "LOW"

    if flagged:
        top_names = ", ".join(p[0] for p in flagged[:3])
        rec = f"Review and revoke unnecessary permissions ({top_names}); switch to one-time prompts where supported."
    else:
        rec = "No high-risk permissions detected. Keep app permissions minimized and updated."

    return PermissionRiskReport(
        service_or_app=service_or_app.strip() or "Unnamed App",
        normalized_permissions=tuple(perms),
        flagged_permissions=tuple(flagged),
        risk_score=score,
        risk_level=level,
        recommendation=rec,
    )


def build_inventory_entry(
    data_category: str,
    service_or_app: str,
    sensitivity: str,
    raw_permissions: list[str] | str,
) -> dict[str, object]:
    report = audit_permissions(service_or_app, raw_permissions, sensitivity=sensitivity)
    return {
        "data_category": data_category.strip() or "General",
        "service_or_app": report.service_or_app,
        "sensitivity": sensitivity.strip().lower() or "medium",
        "permissions": list(report.normalized_permissions),
        "risk_score": report.risk_score,
        "risk_level": report.risk_level,
        "recommendation": report.recommendation,
        "flagged": report.flagged_permissions,
    }
