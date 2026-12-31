"""Explainable weighted risk scoring engine."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class RiskFactor:
    name: str
    points: int
    evidence: str


@dataclass(frozen=True)
class RiskAssessment:
    score: int
    severity: str  # "LOW" | "MEDIUM" | "HIGH" | "CRITICAL"
    confidence: float  # 0.0 .. 1.0
    factors: tuple[RiskFactor, ...]
    summary: str


def calculate_risk_score(
    factors: list[RiskFactor],
    evidence_count: int = 1,
    context_label: str = "activity",
) -> RiskAssessment:
    total = max(0, min(100, sum(max(0, f.points) for f in factors)))
    if total >= 75:
        severity = "CRITICAL"
    elif total >= 50:
        severity = "HIGH"
    elif total >= 25:
        severity = "MEDIUM"
    else:
        severity = "LOW"

    confidence = min(0.95, round(0.42 + 0.12 * min(evidence_count, 4) + (0.08 if total >= 50 else 0.0), 2))
    if factors:
        top = ", ".join(f.name for f in sorted(factors, key=lambda x: x.points, reverse=True)[:3])
        summary = f"{severity} risk ({total}/100) for {context_label}. Key drivers: {top}."
    else:
        summary = f"LOW risk ({total}/100) for {context_label}. No significant risk indicators matched."

    return RiskAssessment(
        score=total,
        severity=severity,
        confidence=confidence,
        factors=tuple(factors),
        summary=summary,
    )
