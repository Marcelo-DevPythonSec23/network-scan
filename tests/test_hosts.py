"""Tests for IPv4 host discovery and its CLI integration."""

import errno
import os
import socket
import sys
import unittest
from argparse import Namespace
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from unittest.mock import call, patch

import main
from CLI.commands import discovery as discovery_cmd
from CLI.engine import run_host_jobs
from CLI.parser import (
    DEFAULT_DISCOVERY_PORTS,
    MAX_DISCOVERY_PORTS,
    MAX_DISCOVERY_TIMEOUT,
    parse_args,
)
from discovery.hosts import (
    DEFAULT_DISCOVERY_PORTS as HOSTS_DEFAULT_PORTS,
    MAX_DISCOVERY_HOSTS,
    HostResult,
    discover_host,
    expand_target,
)


class DiscoveryParserTests(unittest.TestCase):
    def parse(self, *arguments: str):
        with patch.object(sys, "argv", ["main.py", *arguments]):
            with redirect_stderr(StringIO()):
                return parse_args()

    def test_discover_defaults_and_cidr_target(self):
        args = self.parse("discover", "192.168.1.0/30")
        self.assertEqual(args.command, "discover")
        self.assertEqual(args.target, "192.168.1.0/30")
        self.assertEqual(args.ports, DEFAULT_DISCOVERY_PORTS)
        self.assertEqual(args.ports, HOSTS_DEFAULT_PORTS)
        self.assertEqual(args.timeout, 1.0)
        self.assertEqual(args.concurrency, 10)
        self.assertFalse(args.verbose)

    def test_discover_accepts_hostname_and_explicit_options(self):
        args = self.parse(
            "discover", "example.com", "--ports", "80,443,80",
            "--timeout", "2.5", "--concurrency", "4", "-v",
        )
        self.assertEqual(args.target, "example.com")
        self.assertEqual(args.ports, (80, 443))
        self.assertEqual(args.timeout, 2.5)
        self.assertEqual(args.concurrency, 4)
        self.assertTrue(args.verbose)

    def test_discover_rejects_invalid_port_lists(self):
        for value in ("", "0", "65536", "80,", ",80", "80,,443", "http"):
            with self.subTest(value=value), self.assertRaises(SystemExit):
                self.parse("discover", "192.168.1.1", "--ports", value)

    def test_discover_rejects_more_than_the_port_limit(self):
        too_many = ",".join(str(port) for port in range(1, MAX_DISCOVERY_PORTS + 2))
        with self.assertRaises(SystemExit):
            self.parse("discover", "192.168.1.1", "--ports", too_many)

    def test_discover_rejects_urls_and_ipv6(self):
        for target in ("https://example.com", "2001:db8::/64", "10.0.0.0/33"):
            with self.subTest(target=target), self.assertRaises(SystemExit):
                self.parse("discover", target)

    def test_discover_normalizes_cidr_host_bits(self):
        args = self.parse("discover", "192.168.1.7/30")
        self.assertEqual(args.target, "192.168.1.4/30")

    def test_discover_rejects_timeout_above_the_cap(self):
        with self.assertRaises(SystemExit):
            self.parse(
                "discover", "192.168.1.1", "--timeout", str(MAX_DISCOVERY_TIMEOUT + 1)
            )

    def test_discover_accepts_timeout_at_the_cap(self):
        args = self.parse(
            "discover", "192.168.1.1", "--timeout", str(MAX_DISCOVERY_TIMEOUT)
        )
        self.assertEqual(args.timeout, MAX_DISCOVERY_TIMEOUT)


class ExpandTargetTests(unittest.TestCase):
    def test_network_uses_usable_hosts_only(self):
        self.assertEqual(
            expand_target("192.168.1.0/30"), ("192.168.1.1", "192.168.1.2")
        )

    def test_point_to_point_and_single_address_prefixes(self):
        self.assertEqual(
            expand_target("192.0.2.0/31"), ("192.0.2.0", "192.0.2.1")
        )
        self.assertEqual(expand_target("192.0.2.9/32"), ("192.0.2.9",))
        self.assertEqual(expand_target("192.0.2.9"), ("192.0.2.9",))

    def test_hostname_is_resolved_to_ipv4_addresses(self):
        with patch(
            "discovery.hosts.resolve_ipv4", return_value=("192.0.2.10",)
        ) as resolver:
            self.assertEqual(expand_target("example.com"), ("192.0.2.10",))
        resolver.assert_called_once_with("example.com")

    def test_range_above_the_limit_is_rejected_before_expansion(self):
        with self.assertRaisesRegex(ValueError, str(MAX_DISCOVERY_HOSTS)):
            expand_target("10.0.0.0/8")

    def test_hostname_above_the_limit_is_rejected(self):
        resolved = tuple(
            f"10.0.{index // 256}.{index % 256}"
            for index in range(MAX_DISCOVERY_HOSTS + 1)
        )
        with patch("discovery.hosts.resolve_ipv4", return_value=resolved):
            with self.assertRaisesRegex(ValueError, str(MAX_DISCOVERY_HOSTS)):
                expand_target("many.example")

    def test_hostname_at_the_limit_is_accepted(self):
        resolved = tuple(f"192.0.2.{index}" for index in range(1, 11))
        with patch("discovery.hosts.resolve_ipv4", return_value=resolved):
            self.assertEqual(
                expand_target("ten.example", max_hosts=10), resolved
            )
        with patch("discovery.hosts.resolve_ipv4", return_value=resolved):
            with self.assertRaises(ValueError):
                expand_target("ten.example", max_hosts=9)

    def test_invalid_network_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "invalid IPv4 network"):
            expand_target("not-a-network/24")

    def test_invalid_max_hosts_is_rejected(self):
        with self.assertRaises(ValueError):
            expand_target("192.0.2.0/30", max_hosts=0)


class DiscoverHostTests(unittest.TestCase):
    def test_accepted_connection_reports_up_with_the_port(self):
        with patch("discovery.hosts.socket.create_connection") as connect:
            result = discover_host("192.0.2.1", (80, 443), 1.5)

        self.assertEqual(result, HostResult("192.0.2.1", "up", 80, "TCP/80 open"))
        connect.assert_called_once_with(("192.0.2.1", 80), timeout=1.5)

    def test_refused_connection_reports_up_because_the_host_answered(self):
        with patch(
            "discovery.hosts.socket.create_connection",
            side_effect=ConnectionRefusedError(),
        ):
            result = discover_host("192.0.2.1", (22,), 1.0)

        self.assertEqual(result.state, "up")
        self.assertEqual(result.port, 22)
        self.assertIn("closed", result.evidence)
        self.assertIn("RST", result.evidence)

    def test_ports_are_tried_in_order_until_a_signal_is_observed(self):
        with patch(
            "discovery.hosts.socket.create_connection",
            side_effect=(socket.timeout("timed out"), ConnectionRefusedError()),
        ) as connect:
            result = discover_host("192.0.2.1", (22, 80, 443), 0.5)

        self.assertEqual(result.state, "up")
        self.assertEqual(result.port, 80)
        self.assertEqual(
            connect.call_args_list,
            [call(("192.0.2.1", 22), timeout=0.5), call(("192.0.2.1", 80), timeout=0.5)],
        )

    def test_silence_on_every_port_is_reported_as_unresponsive(self):
        with patch(
            "discovery.hosts.socket.create_connection",
            side_effect=socket.timeout("timed out"),
        ):
            result = discover_host("192.0.2.1", (22, 80), 0.1)

        self.assertEqual(result.state, "unresponsive")
        self.assertIsNone(result.port)
        self.assertIn("22, 80", result.evidence)
        self.assertIn("timeout", result.evidence)

    def test_unexpected_socket_error_is_kept_as_evidence(self):
        error = OSError(errno.ENETUNREACH, os.strerror(errno.ENETUNREACH))
        with patch("discovery.hosts.socket.create_connection", side_effect=error):
            result = discover_host("192.0.2.1", (80,), 0.1)

        self.assertEqual(result.state, "unresponsive")
        self.assertIn("Network is unreachable", result.evidence)

    def test_file_descriptor_exhaustion_is_reraised(self):
        for error_number in (errno.EMFILE, errno.ENFILE):
            with self.subTest(error_number=error_number):
                error = OSError(error_number, os.strerror(error_number))
                with patch(
                    "discovery.hosts.socket.create_connection", side_effect=error
                ):
                    with self.assertRaises(OSError) as raised:
                        discover_host("192.0.2.1", (80,), 0.1)
                self.assertEqual(raised.exception.errno, error_number)

    def test_empty_port_list_is_rejected(self):
        with self.assertRaises(ValueError):
            discover_host("192.0.2.1", (), 1.0)

    def test_loopback_open_and_closed_ports_count_as_up(self):
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        open_port = listener.getsockname()[1]
        try:
            open_result = discover_host("127.0.0.1", (open_port,), 1.0)
        finally:
            listener.close()

        temporary = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        temporary.bind(("127.0.0.1", 0))
        closed_port = temporary.getsockname()[1]
        temporary.close()
        closed_result = discover_host("127.0.0.1", (closed_port,), 1.0)

        self.assertEqual(open_result.state, "up")
        self.assertIn("open", open_result.evidence)
        self.assertEqual(closed_result.state, "up")
        self.assertIn("closed", closed_result.evidence)


class HostResultTests(unittest.TestCase):
    def test_valid_results_are_accepted(self):
        self.assertEqual(HostResult("192.0.2.1", "up", 80, "TCP/80 open").port, 80)
        self.assertEqual(
            HostResult("192.0.2.1", "unresponsive", evidence="no signal").state,
            "unresponsive",
        )

    def test_invalid_results_are_rejected(self):
        cases = (
            {"host": "", "state": "up", "evidence": "x"},
            {"host": "192.0.2.1", "state": "down", "evidence": "x"},
            {"host": "192.0.2.1", "state": "up", "port": 0, "evidence": "x"},
            {"host": "192.0.2.1", "state": "up", "evidence": ""},
        )
        for case in cases:
            with self.subTest(case=case), self.assertRaises(ValueError):
                HostResult(**case)


class DiscoveryFlowTests(unittest.TestCase):
    def _run(self, args, outcomes=None, side_effect=None, verbose=False):
        args.verbose = verbose
        stdout, stderr = StringIO(), StringIO()
        with (
            patch("main.parse_args", return_value=args),
            patch.object(discovery_cmd, "run_host_jobs") as run_jobs,
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            if side_effect is not None:
                run_jobs.side_effect = side_effect
            elif outcomes is not None:
                run_jobs.return_value = iter(outcomes)
            status = main.main()
        return status, stdout.getvalue(), stderr.getvalue()

    def _args(self, target="192.168.1.0/30"):
        return Namespace(
            command="discover", target=target, ports=(80,), timeout=1.0,
            concurrency=10, verbose=False,
        )

    def test_up_hosts_are_printed_and_summarized(self):
        outcomes = (
            ("192.168.1.1", HostResult("192.168.1.1", "up", 80, "TCP/80 open")),
            (
                "192.168.1.2",
                HostResult("192.168.1.2", "unresponsive", evidence="no signal"),
            ),
        )
        status, stdout, stderr = self._run(self._args(), outcomes)

        self.assertEqual(status, 0)
        self.assertIn("192.168.1.1 up (TCP/80 open)", stdout)
        self.assertNotIn("192.168.1.2", stdout)
        self.assertIn("1 host(s) up out of 2 scanned", stderr)

    def test_verbose_also_shows_unresponsive_hosts(self):
        outcomes = (
            (
                "192.168.1.1",
                HostResult("192.168.1.1", "unresponsive", evidence="no signal"),
            ),
        )
        status, stdout, stderr = self._run(self._args("192.168.1.1"), outcomes, verbose=True)
        self.assertEqual(status, 0)
        self.assertIn("unresponsive (no signal)", stdout)
        self.assertIn("0 host(s) up out of 1 scanned", stderr)

    def test_evidence_is_escaped_in_discover_text_output(self):
        # SEC6-001: control characters in evidence must not reach the terminal.
        outcomes = (
            (
                "192.168.1.1",
                HostResult("192.168.1.1", "up", 80, "TCP/80 open\x1b[31m"),
            ),
        )
        status, stdout, _stderr = self._run(self._args(), outcomes)
        self.assertEqual(status, 0)
        self.assertIn("TCP/80 open\\x1b[31m", stdout)
        self.assertNotIn("\x1b", stdout)

    def test_worker_failure_is_reported_and_does_not_hide_other_hosts(self):
        outcomes = (
            ("192.168.1.1", RuntimeError("worker failure")),
            ("192.168.1.2", HostResult("192.168.1.2", "up", 80, "TCP/80 open")),
        )
        status, stdout, stderr = self._run(self._args(), outcomes)

        self.assertEqual(status, 1)
        self.assertIn("discovery worker failed for 192.168.1.1", stderr)
        self.assertIn("192.168.1.2 up", stdout)

    def test_file_descriptor_exhaustion_has_actionable_error(self):
        error = OSError(errno.EMFILE, os.strerror(errno.EMFILE))
        status, stdout, stderr = self._run(
            self._args(), outcomes=(("192.168.1.1", error),)
        )

        self.assertEqual(status, 1)
        self.assertIn("too many open files", stderr)
        self.assertIn("reduce --concurrency", stderr)
        self.assertIn("ulimit -n", stderr)
        self.assertIn("0 host(s) up out of 2 scanned", stderr)
        self.assertEqual(stdout, "")

    def test_file_descriptor_exhaustion_while_submitting_also_summarizes(self):
        error = OSError(errno.EMFILE, os.strerror(errno.EMFILE))
        status, stdout, stderr = self._run(self._args(), side_effect=error)

        self.assertEqual(status, 1)
        self.assertIn("too many open files", stderr)
        self.assertIn("0 host(s) up out of 2 scanned", stderr)
        self.assertEqual(stdout, "")

    def test_range_above_limit_returns_configuration_error(self):
        status, stdout, stderr = self._run(self._args("10.0.0.0/8"))

        self.assertEqual(status, 2)
        self.assertIn(str(MAX_DISCOVERY_HOSTS), stderr)
        self.assertEqual(stdout, "")

    def test_resolution_failure_returns_configuration_error(self):
        status, stdout, stderr = self._run(
            self._args("missing.example"), side_effect=socket.gaierror("not found")
        )

        self.assertEqual(status, 2)
        self.assertIn("could not resolve missing.example", stderr)
        self.assertEqual(stdout, "")

    def test_interrupt_prints_message_and_exits_130(self):
        with patch("os._exit", side_effect=SystemExit(130)) as exit_now:
            with self.assertRaises(SystemExit) as raised:
                self._run(self._args(), side_effect=KeyboardInterrupt)

        self.assertEqual(raised.exception.code, 130)
        exit_now.assert_called_once_with(130)

    def test_discover_command_is_dispatched_with_banner_on_stderr(self):
        args = self._args()
        stdout, stderr = StringIO(), StringIO()
        with (
            patch("main.parse_args", return_value=args),
            patch.object(main, "run_discovery", return_value=0) as discover,
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            status = main.main()

        self.assertEqual(status, 0)
        discover.assert_called_once_with(args)
        self.assertIn("NETWORK SCANNER", stderr.getvalue())
        self.assertNotIn("NETWORK SCANNER", stdout.getvalue())


class RunHostJobsTests(unittest.TestCase):
    def test_configuration_is_forwarded_to_each_host_probe(self):
        def probe(host, ports, timeout):
            return HostResult(host, "up", ports[0], f"TCP/{ports[0]} open")

        with patch("CLI.engine.discover_host", side_effect=probe) as discover:
            outcomes = list(
                run_host_jobs(
                    ("192.0.2.1", "192.0.2.2"), (80, 443), 2.0, 2
                )
            )

        self.assertEqual(
            [host for host, _result in outcomes], ["192.0.2.1", "192.0.2.2"]
        )
        self.assertEqual(
            discover.call_args_list,
            [call("192.0.2.1", (80, 443), 2.0), call("192.0.2.2", (80, 443), 2.0)],
        )

    def test_worker_exception_is_yielded_with_its_host(self):
        with patch("CLI.engine.discover_host", side_effect=RuntimeError("boom")):
            outcomes = list(run_host_jobs(("192.0.2.1",), (80,), 1.0, 1))

        self.assertEqual(outcomes[0][0], "192.0.2.1")
        self.assertIsInstance(outcomes[0][1], RuntimeError)
