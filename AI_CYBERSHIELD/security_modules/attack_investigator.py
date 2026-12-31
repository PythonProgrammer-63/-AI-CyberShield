"""Cyber Attack Investigator: log parsing, IOC extraction, IP scope & timeline builder.

Strictly distinguishes Observed Facts, Intelligence Matches, and Hypotheses.
Remember: An IP address is a network indicator, NOT proof of a person's identity.
"""

from __future__ import annotations

import ipaddress
import re
from collections import Counter
from dataclasses import dataclass

from backend.database.module_repository import ModuleDataRepository
from backend.exceptions import ValidationError

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|io|gov|edu|ru|cn|xyz|top|tk|info|biz|co|in)\b", re.IGNORECASE)
_URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)
_SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
_MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_TS_RE = re.compile(r"\b(\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}|[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})")

IDENTITY_DISCLAIMER = (
    "An IP address is a network indicator, not proof of an individual's identity. "
    "NAT, VPNs, proxies, and compromised hosts commonly share or obscure source IPs."
)


def classify_ip_scope(ip_str: str) -> str:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return "invalid"
    if ip_obj.is_loopback:
        return "loopback"
    if ip_obj.is_private:
        return "private_rfc1918"
    if ip_obj.is_link_local:
        return "link_local"
    if ip_obj.is_multicast:
        return "multicast"
    if ip_obj.is_reserved:
        return "reserved"
    return "public_routable"


@dataclass(frozen=True)
class InvestigationReport:
    title: str
    log_source: str
    iocs: dict[str, object]
    timeline: list[dict[str, str]]
    observed_facts: list[str]
    intelligence_matches: list[str]
    hypotheses: list[str]
    disclaimer: str = IDENTITY_DISCLAIMER


class AttackInvestigator:
    """Investigates firewall, server, and auth logs without unauthorized retaliation."""

    def __init__(self, repo: ModuleDataRepository) -> None:
        self._repo = repo

    def investigate_logs(
        self,
        user_id: int,
        title: str,
        raw_logs: str,
        log_source: str = "uploaded_logs",
        local_ioc_watchlist: set[str] | None = None,
    ) -> InvestigationReport:
        if not raw_logs.strip():
            raise ValidationError("Provide firewall, server, or network log lines to investigate.")

        watchlist = {item.strip().lower() for item in (local_ioc_watchlist or set()) if item.strip()}
        lines = [ln.strip() for ln in raw_logs.splitlines() if ln.strip()]

        ip_counter: Counter[str] = Counter()
        domains: set[str] = set()
        urls: set[str] = set()
        hashes: set[str] = set()
        cves: set[str] = set()
        timeline: list[dict[str, str]] = []
        intel_matches: list[str] = []

        for idx, line in enumerate(lines, start=1):
            for match in _IPV4_RE.findall(line):
                try:
                    ipaddress.ip_address(match)
                    ip_counter[match] += 1
                except ValueError:
                    continue
            domains.update(d.lower() for d in _DOMAIN_RE.findall(line))
            urls.update(_URL_RE.findall(line))
            hashes.update(h.lower() for h in _SHA256_RE.findall(line))
            hashes.update(h.lower() for h in _MD5_RE.findall(line))
            cves.update(c.upper() for c in _CVE_RE.findall(line))

            ts_match = _TS_RE.search(line)
            if ts_match or any(kw in line.lower() for kw in ("deny", "drop", "failed", "error", "unauthorized", "attack")):
                timeline.append(
                    {
                        "line": str(idx),
                        "timestamp": ts_match.group(1) if ts_match else f"line-{idx}",
                        "event": line[:180],
                    }
                )

        ip_details = [
            {"ip": ip, "count": cnt, "scope": classify_ip_scope(ip)}
            for ip, cnt in ip_counter.most_common(25)
        ]

        for ip in ip_counter:
            if ip.lower() in watchlist:
                intel_matches.append(f"Watchlist match for IP indicator: {ip}")
        for dom in sorted(domains):
            if dom in watchlist:
                intel_matches.append(f"Watchlist match for domain indicator: {dom}")
        for h in sorted(hashes):
            if h in watchlist:
                intel_matches.append(f"Watchlist match for file hash indicator: {h}")

        observed_facts = [
            f"Parsed {len(lines)} log line(s) from '{log_source}'.",
            f"Extracted {len(ip_counter)} unique IPv4 indicator(s), {len(domains)} domain(s), {len(urls)} URL(s), {len(hashes)} hash(es), and {len(cves)} CVE reference(s).",
        ]
        if ip_details:
            top = ip_details[0]
            observed_facts.append(
                f"Most frequent observed IP indicator: {top['ip']} ({top['count']} events, scope: {top['scope']})."
            )

        hypotheses: list[str] = []
        lower_all = raw_logs.lower()
        if any(ip["count"] >= 4 for ip in ip_details) and ("failed" in lower_all or "401" in lower_all):
            hypotheses.append("Hypothesis: Repeated failures from a single IP may indicate brute-force or credential stuffing.")
        if ("deny" in lower_all or "drop" in lower_all) and len(ip_counter) >= 1:
            hypotheses.append("Hypothesis: Blocked firewall entries may reflect automated scanning or misconfigured clients.")
        if cves:
            hypotheses.append("Hypothesis: CVE identifiers in logs warrant checking patch status of affected services.")
        if not hypotheses:
            hypotheses.append("Hypothesis: Insufficient anomalous evidence to confirm malicious activity; correlate with additional logs.")

        iocs: dict[str, object] = {
            "ips": ip_details,
            "domains": sorted(domains)[:30],
            "urls": sorted(urls)[:30],
            "hashes": sorted(hashes)[:30],
            "cves": sorted(cves)[:20],
        }
        findings: dict[str, object] = {
            "observed_facts": observed_facts,
            "intelligence_matches": intel_matches,
            "hypotheses": hypotheses,
            "disclaimer": IDENTITY_DISCLAIMER,
        }
        self._repo.save_investigation(
            user_id=user_id,
            title=title.strip() or "Log Investigation",
            log_source=log_source,
            iocs=iocs,
            timeline=timeline[:50],
            findings=findings,
        )
        return InvestigationReport(
            title=title.strip() or "Log Investigation",
            log_source=log_source,
            iocs=iocs,
            timeline=timeline[:50],
            observed_facts=observed_facts,
            intelligence_matches=intel_matches,
            hypotheses=hypotheses,
        )

    def list_investigations(self, user_id: int) -> list[dict[str, object]]:
        return self._repo.list_investigations(user_id)
