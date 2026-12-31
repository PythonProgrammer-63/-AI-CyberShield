"""Parameterized SQLite repositories for AI CyberShield Modules 1-8."""

from __future__ import annotations

import json
from typing import Any

from backend.database.connection import DatabaseManager
from backend.database.repositories import utc_now_iso


def _load_json(raw: str | None, fallback: Any) -> Any:
    if not raw:
        return fallback
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return fallback


class ModuleDataRepository:
    """Thread-safe parameterized CRUD helper for security modules and automation tables."""

    def __init__(self, db: DatabaseManager) -> None:
        self._db = db

    # --- Threat Intelligence History ---
    def save_threat(
        self,
        user_id: int,
        source: str,
        category: str,
        risk_score: int,
        severity: str,
        summary: str,
        explanation: dict[str, Any],
    ) -> int:
        now = utc_now_iso()
        with self._db.transaction() as conn:
            cur = conn.execute(
                """
                INSERT INTO threat_history
                (user_id, source, category, risk_score, severity, summary, explanation_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (user_id, source, category, int(risk_score), severity, summary, json.dumps(explanation), now),
            )
            return int(cur.lastrowid)

    def list_threats(self, user_id: int, limit: int = 30) -> list[dict[str, Any]]:
        with self._db.transaction() as conn:
            rows = conn.execute(
                "SELECT * FROM threat_history WHERE user_id = ? ORDER BY id DESC LIMIT ?",
                (user_id, max(1, min(limit, 200))),
            ).fetchall()
        return [
            {
                "id": int(r["id"]),
                "source": r["source"],
                "category": r["category"],
                "risk_score": int(r["risk_score"]),
                "severity": r["severity"],
                "summary": r["summary"],
                "explanation": _load_json(r["explanation_json"], {}),
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    # --- Network Inventory ---
    def upsert_network_host(
        self,
        user_id: int,
        ip_address: str,
        mac_address: str | None,
        hostname: str | None,
        status: str,
        open_ports: list[int],
        services: list[dict[str, Any]],
        source: str,
    ) -> None:
        now = utc_now_iso()
        with self._db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO network_hosts
                (user_id, ip_address, mac_address, hostname, status, open_ports_json, services_json, source, last_seen_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(user_id, ip_address) DO UPDATE SET
                    mac_address = COALESCE(excluded.mac_address, network_hosts.mac_address),
                    hostname = COALESCE(excluded.hostname, network_hosts.hostname),
                    status = excluded.status,
                    open_ports_json = excluded.open_ports_json,
                    services_json = excluded.services_json,
                    source = excluded.source,
                    last_seen_at = excluded.last_seen_at
                """,
                (
                    user_id,
                    ip_address,
                    mac_address,
                    hostname,
                    status,
                    json.dumps(sorted(set(open_ports))),
                    json.dumps(services),
                    source,
                    now,
                ),
            )

    def list_network_hosts(self, user_id: int, limit: int = 100) -> list[dict[str, Any]]:
        with self._db.transaction() as conn:
            rows = conn.execute(
                "SELECT * FROM network_hosts WHERE user_id = ? ORDER BY last_seen_at DESC LIMIT ?",
                (user_id, max(1, min(limit, 500))),
            ).fetchall()
        return [
            {
                "id": int(r["id"]),
                "ip_address": r["ip_address"],
                "mac_address": r["mac_address"] or "Unknown",
                "hostname": r["hostname"] or "—",
                "status": r["status"],
                "open_ports": _load_json(r["open_ports_json"], []),
                "services": _load_json(r["services_json"], []),
                "source": r["source"],
                "last_seen_at": r["last_seen_at"],
            }
            for r in rows
        ]

    # --- Vulnerability Findings ---
    def save_vulnerability(
        self,
        user_id: int,
        target: str,
        finding_type: str,
        title: str,
        severity: str,
        cve_id: str | None,
        evidence: str,
        remediation: str,
    ) -> int:
        now = utc_now_iso()
        with self._db.transaction() as conn:
            cur = conn.execute(
                """
                INSERT INTO vulnerability_findings
                (user_id, target, finding_type, title, severity, cve_id, evidence, remediation, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (user_id, target, finding_type, title, severity, cve_id, evidence, remediation, now),
            )
            return int(cur.lastrowid)

    def list_vulnerabilities(self, user_id: int, limit: int = 50) -> list[dict[str, Any]]:
        with self._db.transaction() as conn:
            rows = conn.execute(
                "SELECT * FROM vulnerability_findings WHERE user_id = ? ORDER BY id DESC LIMIT ?",
                (user_id, max(1, min(limit, 300))),
            ).fetchall()
        return [dict(r) for r in rows]

    # --- Privacy Inventory ---
    def save_privacy_item(
        self,
        user_id: int,
        data_category: str,
        service_or_app: str,
        sensitivity: str,
        permissions: list[str],
        risk_score: int,
        risk_level: str,
        recommendation: str,
    ) -> int:
        now = utc_now_iso()
        with self._db.transaction() as conn:
            cur = conn.execute(
                """
                INSERT INTO privacy_inventory
                (user_id, data_category, service_or_app, sensitivity, permissions_json, risk_score, risk_level, recommendation, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    user_id,
                    data_category,
                    service_or_app,
                    sensitivity,
                    json.dumps(permissions),
                    int(risk_score),
                    risk_level,
                    recommendation,
                    now,
                ),
            )
            return int(cur.lastrowid)

    def list_privacy_items(self, user_id: int, limit: int = 100) -> list[dict[str, Any]]:
        with self._db.transaction() as conn:
            rows = conn.execute(
                "SELECT * FROM privacy_inventory WHERE user_id = ? ORDER BY id DESC LIMIT ?",
                (user_id, max(1, min(limit, 300))),
            ).fetchall()
        return [
            {
                "id": int(r["id"]),
                "data_category": r["data_category"],
                "service_or_app": r["service_or_app"],
                "sensitivity": r["sensitivity"],
                "permissions": _load_json(r["permissions_json"], []),
                "risk_score": int(r["risk_score"]),
                "risk_level": r["risk_level"],
                "recommendation": r["recommendation"],
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    # --- Phishing History ---
    def save_phishing_check(
        self,
        user_id: int,
        input_kind: str,
        indicator: str,
        verdict: str,
        risk_score: int,
        confidence: float,
        reasons: list[str],
    ) -> int:
        now = utc_now_iso()
        with self._db.transaction() as conn:
            cur = conn.execute(
                """
                INSERT INTO phishing_checks
                (user_id, input_kind, indicator, verdict, risk_score, confidence, reasons_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (user_id, input_kind, indicator[:240], verdict, int(risk_score), float(confidence), json.dumps(reasons), now),
            )
            return int(cur.lastrowid)

    def list_phishing_checks(self, user_id: int, limit: int = 40) -> list[dict[str, Any]]:
        with self._db.transaction() as conn:
            rows = conn.execute(
                "SELECT * FROM phishing_checks WHERE user_id = ? ORDER BY id DESC LIMIT ?",
                (user_id, max(1, min(limit, 200))),
            ).fetchall()
        return [
            {
                "id": int(r["id"]),
                "input_kind": r["input_kind"],
                "indicator": r["indicator"],
                "verdict": r["verdict"],
                "risk_score": int(r["risk_score"]),
                "confidence": float(r["confidence"]),
                "reasons": _load_json(r["reasons_json"], []),
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    # --- Assistant Messages ---
    def save_assistant_message(
        self,
        user_id: int,
        role: str,
        content: str,
        context_tag: str = "general",
        prompt_injection_flagged: bool = False,
    ) -> int:
        now = utc_now_iso()
        with self._db.transaction() as conn:
            cur = conn.execute(
                """
                INSERT INTO assistant_messages
                (user_id, role, content, context_tag, prompt_injection_flagged, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (user_id, role, content[:6000], context_tag, int(prompt_injection_flagged), now),
            )
            return int(cur.lastrowid)

    def list_assistant_messages(self, user_id: int, limit: int = 40) -> list[dict[str, Any]]:
        with self._db.transaction() as conn:
            rows = conn.execute(
                "SELECT * FROM assistant_messages WHERE user_id = ? ORDER BY id DESC LIMIT ?",
                (user_id, max(1, min(limit, 100))),
            ).fetchall()
        return [
            {
                "id": int(r["id"]),
                "role": r["role"],
                "content": r["content"],
                "context_tag": r["context_tag"],
                "prompt_injection_flagged": bool(r["prompt_injection_flagged"]),
                "created_at": r["created_at"],
            }
            for r in reversed(rows)
        ]

    # --- Incident Investigations ---
    def save_investigation(
        self,
        user_id: int,
        title: str,
        log_source: str,
        iocs: dict[str, Any],
        timeline: list[dict[str, Any]],
        findings: dict[str, Any],
    ) -> int:
        now = utc_now_iso()
        with self._db.transaction() as conn:
            cur = conn.execute(
                """
                INSERT INTO incident_investigations
                (user_id, title, log_source, iocs_json, timeline_json, findings_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (user_id, title[:120], log_source[:80], json.dumps(iocs), json.dumps(timeline), json.dumps(findings), now),
            )
            return int(cur.lastrowid)

    def list_investigations(self, user_id: int, limit: int = 30) -> list[dict[str, Any]]:
        with self._db.transaction() as conn:
            rows = conn.execute(
                "SELECT * FROM incident_investigations WHERE user_id = ? ORDER BY id DESC LIMIT ?",
                (user_id, max(1, min(limit, 100))),
            ).fetchall()
        return [
            {
                "id": int(r["id"]),
                "title": r["title"],
                "log_source": r["log_source"],
                "iocs": _load_json(r["iocs_json"], {}),
                "timeline": _load_json(r["timeline_json"], []),
                "findings": _load_json(r["findings_json"], {}),
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    # --- Automation Jobs & Alerts ---
    def create_job(
        self,
        user_id: int,
        name: str,
        check_type: str,
        interval_minutes: int,
        requires_approval: bool,
        next_run_at: str,
    ) -> int:
        with self._db.transaction() as conn:
            cur = conn.execute(
                """
                INSERT INTO automation_jobs
                (user_id, name, check_type, interval_minutes, enabled, requires_approval, next_run_at)
                VALUES (?, ?, ?, ?, 1, ?, ?)
                """,
                (user_id, name[:100], check_type, max(5, int(interval_minutes)), int(requires_approval), next_run_at),
            )
            return int(cur.lastrowid)

    def list_jobs(self, user_id: int) -> list[dict[str, Any]]:
        with self._db.transaction() as conn:
            rows = conn.execute(
                "SELECT * FROM automation_jobs WHERE user_id = ? ORDER BY id DESC",
                (user_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    def mark_job_run(self, job_id: int, user_id: int, last_run_at: str, next_run_at: str) -> None:
        with self._db.transaction() as conn:
            conn.execute(
                "UPDATE automation_jobs SET last_run_at = ?, next_run_at = ? WHERE id = ? AND user_id = ?",
                (last_run_at, next_run_at, job_id, user_id),
            )

    def toggle_job(self, job_id: int, user_id: int, enabled: bool) -> None:
        with self._db.transaction() as conn:
            conn.execute(
                "UPDATE automation_jobs SET enabled = ? WHERE id = ? AND user_id = ?",
                (int(enabled), job_id, user_id),
            )

    def create_alert(
        self,
        user_id: int,
        severity: str,
        title: str,
        detail: str,
        job_id: int | None = None,
        requires_confirmation: bool = False,
    ) -> int:
        now = utc_now_iso()
        with self._db.transaction() as conn:
            cur = conn.execute(
                """
                INSERT INTO security_alerts
                (user_id, job_id, severity, title, detail, status, requires_confirmation, created_at)
                VALUES (?, ?, ?, ?, ?, 'open', ?, ?)
                """,
                (user_id, job_id, severity.upper(), title[:120], detail[:600], int(requires_confirmation), now),
            )
            return int(cur.lastrowid)

    def list_alerts(self, user_id: int, limit: int = 50) -> list[dict[str, Any]]:
        with self._db.transaction() as conn:
            rows = conn.execute(
                "SELECT * FROM security_alerts WHERE user_id = ? ORDER BY id DESC LIMIT ?",
                (user_id, max(1, min(limit, 200))),
            ).fetchall()
        return [dict(r) for r in rows]

    def update_alert_status(self, alert_id: int, user_id: int, status: str, confirmed: bool = False) -> None:
        now = utc_now_iso() if confirmed else None
        with self._db.transaction() as conn:
            conn.execute(
                """
                UPDATE security_alerts
                SET status = ?, confirmed_at = COALESCE(?, confirmed_at)
                WHERE id = ? AND user_id = ?
                """,
                (status, now, alert_id, user_id),
            )

    # --- Encrypted Vault ---
    def upsert_vault_item(self, user_id: int, item_key: str, ciphertext: str, algo: str) -> None:
        now = utc_now_iso()
        with self._db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO encrypted_vault (user_id, item_key, ciphertext, algo, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(user_id, item_key) DO UPDATE SET
                    ciphertext = excluded.ciphertext,
                    algo = excluded.algo,
                    updated_at = excluded.updated_at
                """,
                (user_id, item_key[:80], ciphertext, algo, now),
            )

    def get_vault_item(self, user_id: int, item_key: str) -> dict[str, str] | None:
        with self._db.transaction() as conn:
            row = conn.execute(
                "SELECT item_key, ciphertext, algo, updated_at FROM encrypted_vault WHERE user_id = ? AND item_key = ?",
                (user_id, item_key),
            ).fetchone()
        return dict(row) if row else None

    def list_vault_keys(self, user_id: int) -> list[dict[str, str]]:
        with self._db.transaction() as conn:
            rows = conn.execute(
                "SELECT item_key, algo, updated_at FROM encrypted_vault WHERE user_id = ? ORDER BY updated_at DESC",
                (user_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    def count_summary(self, user_id: int) -> dict[str, int]:
        tables = (
            ("threats", "threat_history"),
            ("hosts", "network_hosts"),
            ("vulnerabilities", "vulnerability_findings"),
            ("privacy_items", "privacy_inventory"),
            ("phishing_checks", "phishing_checks"),
            ("investigations", "incident_investigations"),
            ("open_alerts", "security_alerts"),
            ("vault_items", "encrypted_vault"),
        )
        counts: dict[str, int] = {}
        with self._db.transaction() as conn:
            for key, table in tables:
                if key == "open_alerts":
                    row = conn.execute(
                        f"SELECT COUNT(*) AS cnt FROM {table} WHERE user_id = ? AND status = 'open'",
                        (user_id,),
                    ).fetchone()
                else:
                    row = conn.execute(
                        f"SELECT COUNT(*) AS cnt FROM {table} WHERE user_id = ?",
                        (user_id,),
                    ).fetchone()
                counts[key] = int(row["cnt"]) if row else 0
        return counts
