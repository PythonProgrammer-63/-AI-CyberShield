"""Explainable AI Phishing & Scam Detector for URLs, emails, and messages."""

from __future__ import annotations

import math
import re
from urllib.parse import parse_qs, urlparse

from ai_engine.anomaly_detection import shannon_entropy
from ai_engine.risk_scoring import RiskFactor, calculate_risk_score
from backend.database.module_repository import ModuleDataRepository
from backend.exceptions import ValidationError

_SUSPICIOUS_TLDS = frozenset({"xyz", "top", "tk", "ml", "ga", "cf", "gq", "zip", "mov", "click", "support", "rest"})
_URL_SHORTENERS = frozenset({"bit.ly", "tinyurl.com", "t.co", "rb.gy", "is.gd", "shorturl.at", "cutt.ly"})
_BRAND_TOKENS = ("paypal", "google", "microsoft", "apple", "amazon", "bank", "chase", "sbi", "hdfc", "netflix", "metamask")
_REDIRECT_PARAMS = frozenset({"redirect", "url", "next", "goto", "return", "target", "dest", "continue"})
_URGENCY_PATTERNS = (
    r"urgent|immediately|act now|within 24 hours|final warning",
    r"account.{0,20}(suspended|locked|compromised|closed|disabled)",
    r"verify.{0,20}(password|account|identity|otp|card|kyc)",
    r"click here|login now|reset now|confirm your bank",
    r"winner|prize|lottery|gift card|crypto giveaway|wire transfer",
)

# Transparent tiny Naive Bayes likelihood ratios (pure Python) for scam-text cues
_SCAM_TOKEN_WEIGHTS: dict[str, float] = {
    "urgent": 1.3,
    "otp": 1.8,
    "password": 1.2,
    "suspended": 1.7,
    "verify": 1.1,
    "click": 0.9,
    "bank": 0.9,
    "wire": 1.4,
    "gift": 1.1,
    "prize": 1.5,
    "kyc": 1.6,
    "crypto": 1.2,
    "refund": 0.8,
    "invoice": 0.6,
    "immediately": 1.3,
    "locked": 1.3,
}


def _naive_bayes_text_score(text: str) -> float:
    tokens = re.findall(r"[a-z]{3,}", text.lower())
    log_odds = -1.6  # cautious prior so clean text stays low-risk
    for tok in set(tokens):
        log_odds += _SCAM_TOKEN_WEIGHTS.get(tok, 0.0)
    return 1.0 / (1.0 + math.exp(-log_odds))


class PhishingDetector:
    """Evaluates URLs, emails, and scam messages with evidence-backed explanations."""

    def __init__(self, repo: ModuleDataRepository) -> None:
        self._repo = repo

    def analyze(self, user_id: int, raw_input: str, input_kind: str = "auto") -> dict[str, object]:
        text = raw_input.strip()
        if not text:
            raise ValidationError("Enter a URL, email text, or suspicious message to analyze.")

        kind = input_kind.lower()
        if kind == "auto":
            looks_like_url = text.startswith(("http://", "https://")) or ("." in text and " " not in text and len(text) < 260)
            kind = "url" if looks_like_url else "message"

        factors: list[RiskFactor] = []
        if kind == "url":
            self._score_url(text, factors)
            # Also check text tokens in query/path
            nb_prob = _naive_bayes_text_score(text)
            if nb_prob >= 0.72:
                factors.append(RiskFactor("Suspicious Keyword Probability", 18, f"Classifier score: {nb_prob:.2f}"))
        else:
            self._score_message(text, factors)
            # Inspect embedded URLs inside messages/emails
            embedded_urls = re.findall(r"https?://[^\s'\"<>]+", text, re.IGNORECASE)
            for u in embedded_urls[:3]:
                self._score_url(u, factors)

        assessment = calculate_risk_score(factors, evidence_count=len(factors) + 1, context_label=kind)
        if assessment.score >= 60:
            verdict = "HIGH RISK — PHISHING INDICATORS"
        elif assessment.score >= 30:
            verdict = "SUSPICIOUS — VERIFY CAREFULLY"
        else:
            verdict = "LOW RISK — NO STRONG INDICATORS"

        reasons = [f"{f.name}: {f.evidence}" for f in assessment.factors]
        if not reasons:
            reasons.append("No common phishing or scam indicators matched. Stay cautious with unfamiliar senders.")

        note = (
            "Heuristic and probabilistic evidence only — never treat a low score as a guarantee of safety, "
            "and never claim a site is definitively malicious without verification."
        )
        self._repo.save_phishing_check(
            user_id=user_id,
            input_kind=kind,
            indicator=text[:240],
            verdict=verdict,
            risk_score=assessment.score,
            confidence=assessment.confidence,
            reasons=reasons,
        )
        return {
            "input_kind": kind,
            "indicator": text[:240],
            "verdict": verdict,
            "risk_score": assessment.score,
            "confidence": assessment.confidence,
            "reasons": reasons,
            "note": note,
        }

    def _score_url(self, raw_url: str, factors: list[RiskFactor]) -> None:
        normalized = raw_url if "://" in raw_url else f"http://{raw_url}"
        parsed = urlparse(normalized)
        host = (parsed.hostname or "").lower()
        path = parsed.path.lower()
        query_keys = {k.lower() for k in parse_qs(parsed.query).keys()}

        if parsed.scheme == "http" and any(kw in path for kw in ("login", "signin", "verify", "bank", "account")):
            factors.append(RiskFactor("Insecure Login URL", 26, "Uses unencrypted HTTP on a credential/account path."))
        if "@" in raw_url:
            factors.append(RiskFactor("URL '@' Obfuscation", 28, "Contains '@' symbol which can disguise the true host."))
        if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host):
            factors.append(RiskFactor("Raw IP Address Host", 25, f"Uses numeric IP ({host}) instead of a domain name."))
        if "xn--" in host:
            factors.append(RiskFactor("Punycode / Homograph Cue", 22, "Domain uses xn-- encoding (potential lookalike characters)."))
        if host in _URL_SHORTENERS:
            factors.append(RiskFactor("URL Shortener", 18, f"Shortened link ({host}) conceals the destination domain."))

        tld = host.rsplit(".", 1)[-1] if "." in host else ""
        if tld in _SUSPICIOUS_TLDS:
            factors.append(RiskFactor("Higher-Abuse TLD", 14, f"Uses '.{tld}' top-level domain frequently seen in spam."))
        if host.count(".") >= 4:
            factors.append(RiskFactor("Excessive Subdomains", 16, f"Host '{host}' contains {host.count('.') + 1} labels."))

        entropy = shannon_entropy(host)
        if len(host) >= 18 and entropy >= 3.85:
            factors.append(RiskFactor("High Domain Entropy", 14, f"Random-looking hostname (entropy {entropy})."))

        if query_keys.intersection(_REDIRECT_PARAMS):
            factors.append(RiskFactor("Redirect Parameter", 16, "Query includes a redirect/forwarding parameter."))

        for brand in _BRAND_TOKENS:
            if brand in host and not host.endswith(f"{brand}.com") and host != f"{brand}.org":
                if "-" in host or "login" in path or "verify" in path or "secure" in host:
                    factors.append(RiskFactor("Possible Brand Lookalike", 24, f"References '{brand}' on host '{host}'."))
                    break

    def _score_message(self, text: str, factors: list[RiskFactor]) -> None:
        hits = 0
        for pattern in _URGENCY_PATTERNS:
            if re.search(pattern, text, re.IGNORECASE):
                hits += 1
        if hits > 0:
            factors.append(RiskFactor("Social Engineering / Urgency Cues", min(40, hits * 15), f"Matched {hits} urgency/fraud pattern(s)."))
        nb_prob = _naive_bayes_text_score(text)
        if nb_prob >= 0.55:
            factors.append(
                RiskFactor(
                    "ML Scam-Text Classifier",
                    round(nb_prob * 28),
                    f"Estimated phishing-language likelihood: {nb_prob:.2f}",
                )
            )

    def list_history(self, user_id: int) -> list[dict[str, object]]:
        return self._repo.list_phishing_checks(user_id)
