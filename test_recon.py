#!/usr/bin/env python3
"""Unit and integration tests for recon.py and demo_target.py."""

from __future__ import annotations

import ipaddress
import json
import os
import socket
import stat
import tempfile
import unittest
from pathlib import Path

import demo_target
import recon


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class ReconTests(unittest.TestCase):
    def test_parse_ports(self) -> None:
        self.assertEqual(recon.parse_ports("22,80-82,22,443"), [22, 80, 81, 82, 443])
        with self.assertRaises(ValueError):
            recon.parse_ports("90-80")
        with self.assertRaises(ValueError):
            recon.parse_ports("abc")
        with self.assertRaises(ValueError):
            recon.parse_ports("70000")

    def test_expand_targets(self) -> None:
        self.assertEqual(recon.expand_targets("127.0.0.1"), [ipaddress.ip_address("127.0.0.1")])
        self.assertEqual(recon.expand_targets("::1"), [ipaddress.ip_address("::1")])
        cidr = recon.expand_targets("127.0.0.0/30")
        self.assertEqual([str(ip) for ip in cidr], ["127.0.0.1", "127.0.0.2"])
        with self.assertRaises(ValueError):
            recon.expand_targets("10.0.0.0/16", max_hosts=256)

    def test_demo_target_loopback_guard(self) -> None:
        with self.assertRaises(ValueError):
            demo_target.start_demo_servers(host="8.8.8.8")

    def test_live_scan_reports_and_baseline_diff(self) -> None:
        p1 = _free_port()
        p2 = _free_port()
        sockets, active, skipped, stop_event, _ = demo_target.start_demo_servers(
            host="127.0.0.1", selected_ports=[p1, p2], quiet=True
        )
        try:
            self.assertEqual(len(active), 2)
            self.assertEqual(skipped, [])

            ip_obj = ipaddress.ip_address("127.0.0.1")
            report = recon.scan_host(
                ip_obj=ip_obj,
                ports=[p1, p2],
                timeout=0.8,
                workers=4,
                use_nmap=False,
                baseline_path=None,
            )
            found_ports = sorted(f.port for f in report.findings)
            self.assertEqual(found_ports, sorted([p1, p2]))
            self.assertTrue(any(f"DemoService-{p1}" in f.banner for f in report.findings))

            with tempfile.TemporaryDirectory() as tmp:
                out_dir = Path(tmp)
                saved = recon.save_reports([report], "127.0.0.1", "all", out_dir)
                self.assertEqual(len(saved), 3)
                for path in saved:
                    self.assertTrue(path.exists())
                    if os.name == "posix":
                        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

                json_path = next(p for p in saved if p.suffix == ".json")
                payload = json.loads(json_path.read_text(encoding="utf-8"))
                self.assertEqual(payload["hosts"][0]["target"], "127.0.0.1")

                # Verify baseline diff detects a closed port and a newly opened port
                diff = recon.compute_baseline_diff(json_path, [p1, 99999], "127.0.0.1")
                self.assertEqual(diff["new_open"], [99999])
                self.assertEqual(diff["closed_since_baseline"], [p2])
                self.assertEqual(diff["unchanged"], [p1])
        finally:
            stop_event.set()
            for sock in sockets:
                sock.close()

    def test_risk_scoring(self) -> None:
        critical = [recon.PortFinding(port=6379, protocol="tcp", service="Redis", severity="CRITICAL", risk_points=25)]
        score, rating = recon.score_risk(critical)
        self.assertEqual(score, 25)
        self.assertEqual(rating, "CRITICAL")

        low_only = [recon.PortFinding(port=443, protocol="tcp", service="HTTPS", severity="INFO", risk_points=1)]
        score, rating = recon.score_risk(low_only)
        self.assertEqual(score, 1)
        self.assertEqual(rating, "LOW")


if __name__ == "__main__":
    unittest.main()
