"""Unit and integration tests for NetworkMonitor, NmapAnalyzer, VulnerabilityScanner, and AttackInvestigator."""

from __future__ import annotations

import unittest
from pathlib import Path

from backend.exceptions import AuthorizationError, ValidationError
from backend.services.app_context import create_app_context
from config.settings import AppConfig
from security_modules.attack_investigator import classify_ip_scope
from security_modules.nmap_analyzer import parse_nmap_output

SAMPLE_NMAP_XML = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <status state="up"/>
    <address addr="192.168.1.25" addrtype="ipv4"/>
    <address addr="AA:BB:CC:DD:EE:FF" addrtype="mac" vendor="LabVendor"/>
    <hostnames><hostname name="lab-server.local"/></hostnames>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open"/>
        <service name="ssh" product="OpenSSH" version="8.2p1"/>
      </port>
      <port protocol="tcp" portid="23">
        <state state="open"/>
        <service name="telnet" product="telnetd"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""


class TestSecurityModules(unittest.TestCase):
    def setUp(self) -> None:
        cfg = AppConfig(db_path=Path(":memory:"), log_file_path=Path("/tmp/cs_sec.log"), scrypt_n=1024)
        self.ctx = create_app_context(config_override=cfg)
        self.auth = self.ctx.auth.register_user("secops", "sec@example.com", "Sec Ops", "Str0ng!Pass#2026", "Str0ng!Pass#2026")

    def tearDown(self) -> None:
        self.ctx.close()

    def test_nmap_xml_and_xxe_rejection(self) -> None:
        hosts = parse_nmap_output(SAMPLE_NMAP_XML)
        self.assertEqual(len(hosts), 1)
        self.assertEqual(hosts[0].ip_address, "192.168.1.25")
        self.assertEqual(hosts[0].open_ports, [22, 23])

        with self.assertRaises(ValidationError):
            parse_nmap_output("<!DOCTYPE foo [<!ENTITY xxe SYSTEM 'file:///etc/passwd'>]><nmaprun/>")

    def test_network_monitor_authorization_and_import(self) -> None:
        with self.assertRaises(AuthorizationError):
            self.ctx.network.scan_authorized_host_ports(self.auth.user.id, "127.0.0.1", authorized=False)
        with self.assertRaises(AuthorizationError):
            self.ctx.network.scan_authorized_host_ports(self.auth.user.id, "8.8.8.8", authorized=True)

        imported = self.ctx.network.import_nmap_results(self.auth.user.id, SAMPLE_NMAP_XML)
        self.assertEqual(imported["hosts_imported"], 1)
        self.assertTrue(imported["security_notes"])
        self.assertEqual(len(self.ctx.network.list_inventory(self.auth.user.id)), 1)

    def test_vulnerability_scanner_cve_and_static_code(self) -> None:
        cve_findings = self.ctx.vulnerabilities.analyze_nmap_output(self.auth.user.id, SAMPLE_NMAP_XML)
        self.assertGreaterEqual(len(cve_findings), 2)
        self.assertTrue(any(f.cve_id == "CVE-2024-6387" for f in cve_findings))

        risky_code = "password = 'hardcoded_secret_value'\neval(user_data)\nsubprocess.run(cmd, shell=True)\n"
        code_findings = self.ctx.vulnerabilities.review_source_code(self.auth.user.id, risky_code)
        self.assertGreaterEqual(len(code_findings), 3)

    def test_attack_investigator_facts_matches_hypotheses(self) -> None:
        logs = "\n".join(
            [
                "2026-12-30 10:00:01 sshd Failed password for admin from 203.0.113.10",
                "2026-12-30 10:00:02 sshd Failed password for admin from 203.0.113.10",
                "2026-12-30 10:00:03 sshd Failed password for admin from 203.0.113.10",
                "2026-12-30 10:00:04 sshd Failed password for admin from 203.0.113.10",
                "2026-12-30 10:01:00 fw DENY 203.0.113.10 -> 192.168.1.25 bad-domain.xyz CVE-2024-6387",
            ]
        )
        report = self.ctx.investigator.investigate_logs(
            user_id=self.auth.user.id,
            title="SSH Burst Case",
            raw_logs=logs,
            local_ioc_watchlist={"203.0.113.10"},
        )
        self.assertEqual(classify_ip_scope("192.168.1.25"), "private_rfc1918")
        self.assertEqual(classify_ip_scope("127.0.0.1"), "loopback")
        self.assertTrue(report.observed_facts)
        self.assertTrue(report.intelligence_matches)
        self.assertTrue(report.hypotheses)
        self.assertIn("not proof", report.disclaimer.lower())


if __name__ == "__main__":
    unittest.main()
