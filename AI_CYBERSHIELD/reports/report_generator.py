"""Professional security report generator (ReportLab PDF + pure-Python PDF 1.4 fallback + JSON + TXT)."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from backend.database.models import User
from backend.database.module_repository import ModuleDataRepository


def _escape_pdf_text(value: str) -> str:
    ascii_safe = value.encode("latin-1", "replace").decode("latin-1")
    return ascii_safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _write_minimal_pdf(lines: list[str], output_path: Path) -> None:
    """Zero-dependency valid PDF 1.4 writer so PDF export works without ReportLab."""
    max_lines = 48
    clipped = lines[:max_lines]
    stream_parts = ["BT", "/F1 10 Tf", "40 760 Td", "14 TL"]
    for idx, line in enumerate(clipped):
        escaped = _escape_pdf_text(line[:98])
        if idx == 0:
            stream_parts.append(f"({escaped}) Tj")
        else:
            stream_parts.append(f"T* ({escaped}) Tj")
    stream_parts.append("ET")
    stream_data = "\n".join(stream_parts).encode("latin-1")

    objects = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> /MediaBox [0 0 612 792] /Contents 5 0 R >>\nendobj\n",
        b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
        f"5 0 obj\n<< /Length {len(stream_data)} >>\nstream\n".encode("ascii") + stream_data + b"\nendstream\nendobj\n",
    ]

    buf = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objects:
        offsets.append(len(buf))
        buf.extend(obj)

    xref_pos = len(buf)
    buf.extend(f"xref\n0 {len(offsets)}\n".encode("ascii"))
    buf.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        buf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.extend(
        f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    output_path.write_bytes(bytes(buf))


class ReportGenerator:
    """Exports consolidated security reports to PDF, JSON, and Markdown/text."""

    def __init__(self, repo: ModuleDataRepository, output_dir: Path) -> None:
        self._repo = repo
        self._output_dir = output_dir

    def _build_payload(self, user: User) -> dict[str, object]:
        return {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "account": {"username": user.username, "role": user.role},
            "summary_counts": self._repo.count_summary(user.id),
            "network_hosts": self._repo.list_network_hosts(user.id, limit=25),
            "vulnerabilities": self._repo.list_vulnerabilities(user.id, limit=25),
            "threats": self._repo.list_threats(user.id, limit=25),
            "phishing_checks": self._repo.list_phishing_checks(user.id, limit=25),
            "privacy_items": self._repo.list_privacy_items(user.id, limit=25),
            "investigations": self._repo.list_investigations(user.id, limit=15),
            "open_alerts": self._repo.list_alerts(user.id, limit=25),
        }

    def _build_lines(self, payload: dict[str, object]) -> list[str]:
        counts = payload["summary_counts"]  # type: ignore[assignment]
        account = payload["account"]  # type: ignore[assignment]
        lines = [
            "AI CYBERSHIELD — CONSOLIDATED SECURITY REPORT",
            f"Generated: {payload['generated_at']}",
            f"Account: {account['username']} ({account['role']})",
            "-" * 72,
            f"Hosts Inventoried: {counts['hosts']} | Vulnerabilities: {counts['vulnerabilities']}",
            f"Threat Analyses: {counts['threats']} | Phishing Checks: {counts['phishing_checks']}",
            f"Privacy Items: {counts['privacy_items']} | Investigations: {counts['investigations']} | Open Alerts: {counts['open_alerts']}",
            "-" * 72,
        ]
        vulns = payload["vulnerabilities"]  # type: ignore[assignment]
        if vulns:
            lines.append("TOP VULNERABILITY FINDINGS:")
            for v in vulns[:8]:
                lines.append(f"  [{v['severity']}] {v['target']} — {v['title']}")
        threats = payload["threats"]  # type: ignore[assignment]
        if threats:
            lines.append("RECENT THREAT ANALYSES:")
            for t in threats[:8]:
                lines.append(f"  [{t['severity']}] ({t['risk_score']}/100) {t['category']} — {t['summary']}")
        phish = payload["phishing_checks"]  # type: ignore[assignment]
        if phish:
            lines.append("RECENT PHISHING CHECKS:")
            for p in phish[:6]:
                lines.append(f"  [{p['risk_score']}/100] {p['verdict']} — {p['indicator'][:50]}")
        lines.append("-" * 72)
        lines.append("Note: IP addresses are network indicators, not proof of personal identity.")
        return lines

    def export_report(self, user: User, fmt: str = "pdf") -> Path:
        self._output_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        safe_user = "".join(ch for ch in user.username if ch.isalnum() or ch in "_-") or "user"
        payload = self._build_payload(user)
        lines = self._build_lines(payload)
        ext = fmt.strip().lower()

        if ext == "json":
            path = self._output_dir / f"cybershield_report_{safe_user}_{stamp}.json"
            path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
            return path

        if ext in {"txt", "md"}:
            path = self._output_dir / f"cybershield_report_{safe_user}_{stamp}.{ext}"
            path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            return path

        path = self._output_dir / f"cybershield_report_{safe_user}_{stamp}.pdf"
        try:
            from reportlab.lib.pagesizes import letter  # type: ignore
            from reportlab.pdfgen import canvas  # type: ignore

            c = canvas.Canvas(str(path), pagesize=letter)
            y = 750
            for line in lines:
                c.drawString(40, y, line[:100])
                y -= 15
                if y < 50:
                    c.showPage()
                    y = 750
            c.save()
        except ImportError:
            _write_minimal_pdf(lines, path)
        return path
