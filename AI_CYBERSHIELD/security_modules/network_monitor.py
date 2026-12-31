"""Authorized local network discovery, socket inspection, and Nmap integration."""

from __future__ import annotations

import ipaddress
import platform
import shutil
import socket
import subprocess
from dataclasses import dataclass
from pathlib import Path

from backend.database.module_repository import ModuleDataRepository
from backend.exceptions import AuthorizationError, ValidationError
from security_modules.nmap_analyzer import ParsedHost, parse_nmap_output

COMMON_PORTS: dict[int, str] = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "pop3",
    139: "netbios-ssn",
    143: "imap",
    443: "https",
    445: "smb",
    3306: "mysql",
    3389: "rdp",
    5432: "postgresql",
    6379: "redis",
    8080: "http-alt",
    8443: "https-alt",
}

SUSPICIOUS_PORTS: dict[int, str] = {
    21: "FTP transmits credentials in plaintext; prefer SFTP/FTPS.",
    23: "Telnet is unencrypted and insecure; disable and use SSH.",
    445: "Exposed SMB can enable ransomware or lateral movement if reachable.",
    3389: "RDP should never be exposed without VPN/MFA.",
    6379: "Redis is frequently unauthenticated if exposed beyond localhost.",
    4444: "Common reverse-shell / unauthorized listener port.",
}


@dataclass(frozen=True)
class LocalInterfaceInfo:
    hostname: str
    local_ip: str
    platform_name: str
    psutil_available: bool
    nmap_installed: bool
    android_sandbox_note: str


class NetworkMonitor:
    """Authorized network security monitor supporting local inspection & Nmap imports."""

    def __init__(self, repo: ModuleDataRepository) -> None:
        self._repo = repo

    def get_local_environment(self) -> LocalInterfaceInfo:
        hostname = socket.gethostname()
        local_ip = "127.0.0.1"
        try:
            resolved = socket.gethostbyname(hostname)
            if resolved:
                local_ip = resolved
        except OSError:
            pass

        try:
            import psutil  # type: ignore  # noqa: F401

            psutil_ok = True
        except ImportError:
            psutil_ok = False

        nmap_ok = shutil.which("nmap") is not None
        return LocalInterfaceInfo(
            hostname=hostname,
            local_ip=local_ip,
            platform_name=f"{platform.system()} {platform.release()}",
            psutil_available=psutil_ok,
            nmap_installed=nmap_ok,
            android_sandbox_note=(
                "On Android without root, raw packet capture and ARP sweeps are blocked by the OS sandbox. "
                "Use Nmap XML imports or authorized single-host TCP checks."
            ),
        )

    def read_local_arp_cache(self) -> list[dict[str, str]]:
        """Best-effort read of /proc/net/arp on Linux (gracefully empty if restricted)."""
        arp_path = Path("/proc/net/arp")
        if not arp_path.exists():
            return []
        entries: list[dict[str, str]] = []
        try:
            lines = arp_path.read_text(encoding="utf-8", errors="ignore").splitlines()
            for line in lines[1:]:
                cols = line.split()
                if len(cols) >= 6 and cols[3] != "00:00:00:00:00:00":
                    entries.append({"ip_address": cols[0], "mac_address": cols[3], "interface": cols[5]})
        except OSError:
            return []
        return entries

    def scan_authorized_host_ports(
        self,
        user_id: int,
        target_ip: str,
        ports: list[int] | None = None,
        authorized: bool = False,
        timeout_sec: float = 0.25,
    ) -> dict[str, object]:
        """Perform a gentle TCP connect check ONLY on explicitly authorized private/loopback targets."""
        if not authorized:
            raise AuthorizationError(
                "Explicit confirmation is required: confirm you own or are authorized to assess this target."
            )
        clean_target = target_ip.strip()
        try:
            ip_obj = ipaddress.ip_address(clean_target)
        except ValueError as exc:
            raise ValidationError("Provide a valid IPv4 or IPv6 address (no CIDR/hostnames).") from exc

        if not (ip_obj.is_loopback or ip_obj.is_private):
            raise AuthorizationError(
                "Direct built-in socket checks are limited to loopback or RFC1918 private lab addresses. "
                "Use imported Nmap output for other authorized assessments."
            )

        check_ports = ports or sorted(COMMON_PORTS.keys())
        open_ports: list[int] = []
        services: list[dict[str, object]] = []
        notes: list[str] = []

        for port in check_ports:
            if not (1 <= int(port) <= 65535):
                continue
            sock = socket.socket(socket.AF_INET6 if ip_obj.version == 6 else socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(max(0.05, min(timeout_sec, 1.5)))
            try:
                if sock.connect_ex((clean_target, int(port))) == 0:
                    svc = COMMON_PORTS.get(int(port), "unknown")
                    open_ports.append(int(port))
                    services.append({"port": int(port), "protocol": "tcp", "state": "open", "service": svc})
                    if int(port) in SUSPICIOUS_PORTS:
                        notes.append(f"Port {port}: {SUSPICIOUS_PORTS[int(port)]}")
            except OSError:
                pass
            finally:
                sock.close()

        hostname: str | None = None
        try:
            hostname = socket.gethostbyaddr(clean_target)[0]
        except OSError:
            hostname = None

        self._repo.upsert_network_host(
            user_id=user_id,
            ip_address=clean_target,
            mac_address=None,
            hostname=hostname,
            status="up",
            open_ports=open_ports,
            services=services,
            source="authorized_tcp_check",
        )
        return {
            "ip_address": clean_target,
            "hostname": hostname or "—",
            "open_ports": open_ports,
            "services": services,
            "security_notes": notes,
        }

    def import_nmap_results(self, user_id: int, raw_output: str) -> dict[str, object]:
        """Parse and persist Nmap XML/text output into the network inventory."""
        hosts: list[ParsedHost] = parse_nmap_output(raw_output)
        flagged_notes: list[str] = []
        for host in hosts:
            self._repo.upsert_network_host(
                user_id=user_id,
                ip_address=host.ip_address,
                mac_address=host.mac_address,
                hostname=host.hostname,
                status=host.status,
                open_ports=host.open_ports,
                services=host.to_service_dicts(),
                source="nmap_import",
            )
            for p in host.open_ports:
                if p in SUSPICIOUS_PORTS:
                    flagged_notes.append(f"{host.ip_address}:{p} — {SUSPICIOUS_PORTS[p]}")

        return {
            "hosts_imported": len(hosts),
            "hosts": hosts,
            "security_notes": flagged_notes,
        }

    def run_optional_nmap_cli(self, target: str, authorized: bool = False) -> str:
        """Invoke local nmap binary safely (list args, shell=False) when installed."""
        if not authorized:
            raise AuthorizationError("Explicit target authorization is required before running Nmap.")
        if shutil.which("nmap") is None:
            raise ValidationError("Nmap binary is not installed on this device. Paste Nmap output to import.")
        try:
            ip_obj = ipaddress.ip_address(target.strip())
        except ValueError as exc:
            raise ValidationError("CLI Nmap scan accepts a single validated IP address.") from exc
        if not (ip_obj.is_private or ip_obj.is_loopback):
            raise AuthorizationError("Direct Nmap CLI execution is restricted to private/lab IP addresses.")
        proc = subprocess.run(
            ["nmap", "-sV", "--top-ports", "50", "-oX", "-", str(ip_obj)],
            capture_output=True,
            text=True,
            timeout=90,
            check=False,
        )
        if proc.returncode != 0:
            raise ValidationError(f"Nmap exited with status {proc.returncode}.")
        return proc.stdout

    def list_inventory(self, user_id: int) -> list[dict[str, object]]:
        return self._repo.list_network_hosts(user_id)
