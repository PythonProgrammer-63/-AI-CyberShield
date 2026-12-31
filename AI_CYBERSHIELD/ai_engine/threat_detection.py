"""Hybrid AI Threat Intelligence Engine: rules + anomaly bursts + explainable findings."""

from __future__ import annotations

import re
from collections import Counter

from ai_engine.anomaly_detection import AnomalyDetector
from ai_engine.risk_scoring import RiskAssessment, RiskFactor, calculate_risk_score
from backend.database.module_repository import ModuleDataRepository
from backend.exceptions import ValidationError

_THREAT_RULES: tuple[tuple[str, str, int, str, str], ...] = (
    ("SQL Injection Probe", r"(union\s+select|or\s+1\s*=\s*1|drop\s+table|'--)", 38, "Use parameterized SQL queries and WAF filtering.", "Database query injection patterns appeared in the submitted logs."),
    ("XSS Attempt", r"(<script|javascript:|onerror\s*=|onload\s*=)", 28, "Escape untrusted output and apply a strict Content-Security-Policy.", "Script injection markup was observed in input/log lines."),
    ("Path Traversal Probe", r"(\.\./|\.\.\\|/etc/passwd|boot\.ini)", 32, "Canonicalize file paths and block parent-directory traversal.", "Directory traversal markers indicate probing for sensitive files."),
    ("Brute-Force / Auth Burst", r"(failed password|authentication failure|invalid user|401 unauthorized|403 forbidden)", 24, "Enable rate limiting, MFA, and temporary account lockout.", "Repeated authentication failures suggest credential guessing."),
    ("Privilege Escalation Signal", r"(sudo:.*command not allowed|unauthorized root|privilege escalat|chmod 777)", 34, "Audit sudoers/IAM permissions and enforce least privilege.", "Unexpected privilege escalation indicators appeared in logs."),
    ("Suspicious Command Execution", r"(powershell\s+-enc|curl\s+.*\|\s*(sh|bash)|wget\s+.*\|\s*sh|nc\s+-e)", 40, "Isolate affected host for verification and inspect parent processes.", "Obfuscated or remote-pipe shell execution signature detected."),
)

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


class ThreatDetectionEngine:
    """Analyzes security logs with hybrid rules and burst anomaly checks."""

    def __init__(self, repo: ModuleDataRepository) -> None:
        self._repo = repo
        self._anomaly = AnomalyDetector(z_threshold=2.8)

    def analyze_logs(
        self,
        user_id: int,
        raw_logs: str,
        source: str = "security_log",
    ) -> dict[str, object]:
        if not raw_logs.strip():
            raise ValidationError("Paste security log lines to analyze.")

        lines = [ln.strip() for ln in raw_logs.splitlines() if ln.strip()]
        factors: list[RiskFactor] = []
        recommendations: list[str] = []
        matched_categories: list[str] = []
        explanations: list[str] = []

        lower_text = raw_logs.lower()
        for name, pattern, weight, rec, plain_exp in _THREAT_RULES:
            hits = len(re.findall(pattern, lower_text, re.IGNORECASE))
            if hits > 0:
                scaled = min(weight + (hits - 1) * 4, 48)
                factors.append(RiskFactor(name=name, points=scaled, evidence=f"{hits} match(es) detected"))
                matched_categories.append(name)
                recommendations.append(rec)
                explanations.append(f"{name}: {plain_exp}")

        # Statistical burst detection per IP indicator
        ip_counts = Counter(_IPV4_RE.findall(raw_logs))
        burst_summary = "No abnormal per-IP frequency burst detected."
        if ip_counts:
            counts_list = [float(c) for c in ip_counts.values()]
            if max(counts_list) >= 6:
                factors.append(
                    RiskFactor(
                        name="High-Volume Source Burst",
                        points=20,
                        evidence=f"Top IP indicator appeared {int(max(counts_list))} times",
                    )
                )
                recommendations.append("Check whether the high-frequency source IP is an authorized scanner or abusive client.")
            if len(counts_list) >= 4:
                anom = self._anomaly.detect_numeric_outliers(counts_list)
                burst_summary = anom.summary
                if anom.anomalies_found > 0:
                    factors.append(
                        RiskFactor(
                            name="Statistical Traffic Anomaly",
                            points=16,
                            evidence=anom.summary,
                        )
                    )

        assessment: RiskAssessment = calculate_risk_score(
            factors=factors,
            evidence_count=len(matched_categories) + (1 if ip_counts else 0),
            context_label=source,
        )
        category = matched_categories[0] if matched_categories else "Normal / Informational"
        if not recommendations:
            recommendations.append("No high-risk signatures found. Continue routine log monitoring and review.")

        explanation_payload = {
            "explanations": explanations or ["No malicious log signatures matched the submitted text."],
            "recommendations": recommendations,
            "factors": [{"name": f.name, "points": f.points, "evidence": f.evidence} for f in assessment.factors],
            "anomaly_note": burst_summary,
            "confidence": assessment.confidence,
            "lines_analyzed": len(lines),
        }
        self._repo.save_threat(
            user_id=user_id,
            source=source,
            category=category,
            risk_score=assessment.score,
            severity=assessment.severity,
            summary=assessment.summary,
            explanation=explanation_payload,
        )
        return {
            "category": category,
            "risk_score": assessment.score,
            "severity": assessment.severity,
            "confidence": assessment.confidence,
            "summary": assessment.summary,
            "explanations": explanation_payload["explanations"],
            "recommendations": recommendations,
            "anomaly_note": burst_summary,
            "lines_analyzed": len(lines),
        }

    def list_history(self, user_id: int) -> list[dict[str, object]]:
        return self._repo.list_threats(user_id)
