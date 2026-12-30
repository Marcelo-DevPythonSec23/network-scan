"""Flow tests for the topology command, including redundant-probe checks.

The topology command must run host discovery exactly once and reuse the
results for the port scan step (EVO-015 Etapa II: no duplicated probes).
"""

import unittest
from argparse import Namespace
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from unittest.mock import patch

import main
from CLI.commands import topology as topology_cmd
from discovery.hosts import HostResult
from discovery.result import ScanResult
from fingerprint.service import ServiceEvidence, ServiceIdentification
from fingerprint.OS import OSEvidence, OSFingerprint


class _TopologyFlowBase(unittest.TestCase):
    def _run(self, args, **targets):
        stdout, stderr = StringIO(), StringIO()
        with (
            patch.object(main, "parse_args", return_value=args),
            patch.object(main, "show_banner"),
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            for name, value in targets.items():
                patcher = patch.object(main, name, **value)
                patcher.start()
                self.addCleanup(patcher.stop)
            status = main.main()
        return status, stdout.getvalue(), stderr.getvalue()

    def _args(self, **values):
        defaults = {
            "command": "topology",
            "target": "192.0.2.0/30",
            "ports": (80, 443),
            "timeout": 1.0,
            "concurrency": 2,
            "include_services": False,
            "include_os_fingerprint": False,
            "verbose": False,
            "format": "text",
        }
        defaults.update(values)
        return Namespace(**defaults)

    def _host_outcomes(self):
        return iter(
            [
                ("192.0.2.1", HostResult("192.0.2.1", "up", 80, "TCP/80 open")),
                ("192.0.2.2", HostResult("192.0.2.2", "unresponsive", None, "no signal")),
            ]
        )


class TopologyRedundantProbeTests(_TopologyFlowBase):
    def test_host_discovery_runs_exactly_once(self):
        calls = {"count": 0}

        def _counting_jobs(*_args, **_kwargs):
            calls["count"] += 1
            return self._host_outcomes()

        with (
            patch.object(topology_cmd, "resolve_ipv4", return_value=("192.0.2.1", "192.0.2.2")),
            patch.object(topology_cmd, "run_host_jobs", side_effect=_counting_jobs),
            patch.object(
                topology_cmd, "scan_port",
                return_value=ScanResult("192.0.2.1", 80, "tcp", "open"),
            ),
        ):
            status, _stdout, _stderr = self._run(self._args())

        self.assertEqual(status, 0)
        # Antes da correcao este contador era 2 (EVO-015 Etapa II).
        self.assertEqual(
            calls["count"], 1,
            "topologia deve reutilizar os resultados da descoberta, "
            "sem reexecutar os probes",
        )

    def test_reachable_hosts_are_reused_from_the_single_discovery_run(self):
        scanned: list[tuple[str, int]] = []

        def _scan(host, port, timeout):
            scanned.append((host, port))
            return ScanResult(host, port, "tcp", "open" if port == 80 else "closed")

        with (
            patch.object(topology_cmd, "resolve_ipv4", return_value=("192.0.2.1", "192.0.2.2")),
            patch.object(topology_cmd, "run_host_jobs", return_value=self._host_outcomes()),
            patch.object(topology_cmd, "scan_port", side_effect=_scan),
        ):
            status, stdout, _stderr = self._run(self._args())

        self.assertEqual(status, 0)
        # Apenas o host alcancavel recebe varredura de portas.
        self.assertEqual({host for host, _port in scanned}, {"192.0.2.1"})
        # 2 hosts + 2 ativos de porta (80 e 443) = 4 ativos.
        self.assertIn("Ativos: 4", stdout)
        self.assertIn("192.0.2.1:80", stdout)
        self.assertIn("192.0.2.1:443", stdout)

    def test_topology_still_reports_services_and_fingerprint_flow(self):
        identification = ServiceIdentification(
            "192.0.2.1", 80, "tcp", "identified", "http", "high",
            evidence=(ServiceEvidence("banner", "HTTP/1.1 lab"),),
        )
        fingerprint = OSFingerprint(
            "192.0.2.1", "probable", "Linux/Unix", "OpenSSH", 0.5,
            evidence=(OSEvidence("banner", "SSH-2.0-OpenSSH_9.6"),),
        )
        with (
            patch.object(topology_cmd, "resolve_ipv4", return_value=("192.0.2.1",)),
            patch.object(
                topology_cmd, "run_host_jobs",
                return_value=iter([("192.0.2.1", HostResult("192.0.2.1", "up", 80, "TCP/80 open"))]),
            ),
            patch.object(topology_cmd, "scan_port", return_value=ScanResult("192.0.2.1", 80, "tcp", "open")),
            patch.object(topology_cmd, "identify_service", return_value=identification),
            patch.object(topology_cmd, "assess_os", return_value=fingerprint),
        ):
            status, stdout, _stderr = self._run(
                self._args(
                    target="192.0.2.1", ports=(80,),
                    include_services=True, include_os_fingerprint=True,
                )
            )

        self.assertEqual(status, 0)
        self.assertIn("SSH-2.0-OpenSSH_9.6", stdout)
        self.assertIn("2 asset(s)", _stderr)


if __name__ == "__main__":
    unittest.main()
