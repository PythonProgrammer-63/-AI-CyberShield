"""Safe Nmap XML and normal text output parser (XXE-hardened)."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

from backend.exceptions import ValidationError

_PORT_LINE_RE = re.compile(
    r"^(?P<port>\d+)/(?P<proto>tcp|udp)\s+(?P<state>open|closed|filtered|open\|filtered)\s+(?P<service>\S+)(?:\s+(?P<version>.*))?$",
    re.IGNORECASE,
)
_REPORT_HEADER_RE = re.compile(
    r"^Nmap scan report for\s+(?:(?P<host>\S+)\s+\((?P<ip>[0-9a-fA-F:.]+)\)|(?P<ip_only>[0-9a-fA-F:.]+))",
    re.IGNORECASE,
)
_MAC_RE = re.compile(r"MAC Address:\s+([0-9A-Fa-f:]{17})(?:\s+\((.*?)\))?")


@dataclass(frozen=True)
class ParsedPort:
    port: int
    protocol: str
    state: str
    service: str
    product: str = ""
    version: str = ""


@dataclass(frozen=True)
class ParsedHost:
    ip_address: str
    status: str = "up"
    hostname: str | None = None
    mac_address: str | None = None
    vendor: str | None = None
    ports: tuple[ParsedPort, ...] = field(default_factory=tuple)

    @property
    def open_ports(self) -> list[int]:
        return [p.port for p in self.ports if p.state == "open"]

    def to_service_dicts(self) -> list[dict[str, object]]:
        return [
            {
                "port": p.port,
                "protocol": p.protocol,
                "state": p.state,
                "service": p.service,
                "product": p.product,
                "version": p.version,
            }
            for p in self.ports
        ]


def parse_nmap_output(raw_text: str) -> list[ParsedHost]:
    """Auto-detect and safely parse Nmap XML or normal text output."""
    text = raw_text.strip()
    if not text:
        raise ValidationError("Nmap output cannot be empty.")
    if text.startswith("<") or "<nmaprun" in text[:400]:
        return parse_nmap_xml(text)
    return parse_nmap_text(text)


def parse_nmap_xml(xml_text: str) -> list[ParsedHost]:
    """Parse Nmap XML while rejecting DOCTYPE/ENTITY declarations (XXE prevention)."""
    upper = xml_text.upper()
    if "<!DOCTYPE" in upper or "<!ENTITY" in upper:
        raise ValidationError("XML DTD/ENTITY declarations are rejected for security.")
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise ValidationError(f"Invalid Nmap XML output: {exc}") from exc

    hosts: list[ParsedHost] = []
    for host_el in root.findall("host"):
        status_el = host_el.find("status")
        status = status_el.attrib.get("state", "unknown") if status_el is not None else "unknown"
        ip_addr = ""
        mac_addr: str | None = None
        vendor: str | None = None

        for addr_el in host_el.findall("address"):
            atype = addr_el.attrib.get("addrtype", "")
            if atype in {"ipv4", "ipv6"} and not ip_addr:
                ip_addr = addr_el.attrib.get("addr", "")
            elif atype == "mac":
                mac_addr = addr_el.attrib.get("addr")
                vendor = addr_el.attrib.get("vendor")

        if not ip_addr:
            continue

        hostname: str | None = None
        hn_el = host_el.find("hostnames/hostname")
        if hn_el is not None:
            hostname = hn_el.attrib.get("name")

        ports: list[ParsedPort] = []
        for port_el in host_el.findall("ports/port"):
            state_el = port_el.find("state")
            service_el = port_el.find("service")
            port_num = int(port_el.attrib.get("portid", "0"))
            proto = port_el.attrib.get("protocol", "tcp")
            state = state_el.attrib.get("state", "unknown") if state_el is not None else "unknown"
            svc_name = service_el.attrib.get("name", "unknown") if service_el is not None else "unknown"
            product = service_el.attrib.get("product", "") if service_el is not None else ""
            version = service_el.attrib.get("version", "") if service_el is not None else ""
            if port_num > 0:
                ports.append(
                    ParsedPort(
                        port=port_num,
                        protocol=proto,
                        state=state,
                        service=svc_name,
                        product=product,
                        version=version,
                    )
                )

        hosts.append(
            ParsedHost(
                ip_address=ip_addr,
                status=status,
                hostname=hostname,
                mac_address=mac_addr,
                vendor=vendor,
                ports=tuple(ports),
            )
        )
    return hosts


def parse_nmap_text(text: str) -> list[ParsedHost]:
    """Parse standard human-readable Nmap stdout output."""
    hosts: list[ParsedHost] = []
    current_ip: str | None = None
    current_host: str | None = None
    current_mac: str | None = None
    current_vendor: str | None = None
    current_ports: list[ParsedPort] = []

    def _flush() -> None:
        if current_ip:
            hosts.append(
                ParsedHost(
                    ip_address=current_ip,
                    status="up",
                    hostname=current_host,
                    mac_address=current_mac,
                    vendor=current_vendor,
                    ports=tuple(current_ports),
                )
            )

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        header_match = _REPORT_HEADER_RE.match(line)
        if header_match:
            _flush()
            current_host = header_match.group("host")
            current_ip = header_match.group("ip") or header_match.group("ip_only")
            current_mac = None
            current_vendor = None
            current_ports = []
            continue

        mac_match = _MAC_RE.search(line)
        if mac_match and current_ip:
            current_mac = mac_match.group(1)
            current_vendor = mac_match.group(2)
            continue

        port_match = _PORT_LINE_RE.match(line)
        if port_match and current_ip:
            ver_raw = (port_match.group("version") or "").strip()
            parts = ver_raw.split(" ", 1) if ver_raw else ["", ""]
            product = parts[0]
            version = parts[1] if len(parts) > 1 else ""
            current_ports.append(
                ParsedPort(
                    port=int(port_match.group("port")),
                    protocol=port_match.group("proto").lower(),
                    state=port_match.group("state").lower(),
                    service=port_match.group("service").lower(),
                    product=product,
                    version=version,
                )
            )

    _flush()
    return hosts
