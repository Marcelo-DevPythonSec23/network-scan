"""Behavior tests for CLI validation and TCP/UDP probe outcomes."""

import errno
import os
from pathlib import Path
import socket
import sys
import unittest
from argparse import Namespace
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from unittest.mock import MagicMock, patch

import main
from CLI.commands import scan as scan_cmd
from CLI.parser import parse_args
from CLI.banner import BLUE, RESET, show_banner
from discovery.result import ScanResult
from discovery.tcp import scan_port
from discovery.udp import scan_udp_port


class BannerTests(unittest.TestCase):
    def test_banner_uses_blue_ansi_color_on_terminal(self):
        output = StringIO()
        output.isatty = lambda: True
        with patch("CLI.banner.sys.stdout", output):
            show_banner()

        self.assertTrue(output.getvalue().startswith(BLUE))
        self.assertTrue(output.getvalue().rstrip().endswith(RESET))
        self.assertIn("NETWORK SCANNER", output.getvalue())

    def test_banner_has_no_ansi_codes_when_output_is_redirected(self):
        output = StringIO()
        with patch("CLI.banner.sys.stdout", output):
            show_banner()

        self.assertNotIn(BLUE, output.getvalue())
        self.assertNotIn(RESET, output.getvalue())
        self.assertIn("NETWORK SCANNER", output.getvalue())


class ParserTests(unittest.TestCase):
    def parse(self, *arguments: str):
        with patch.object(sys, "argv", ["main.py", *arguments]):
            with redirect_stderr(StringIO()):
                return parse_args()

    def test_valid_ipv4_is_normalized(self):
        self.assertEqual(self.parse("192.168.1.1").target, "192.168.1.1")

    def test_invalid_ipv4_is_rejected(self):
        with self.assertRaises(SystemExit):
            self.parse("192.168.1.999")

    def test_out_of_range_port_is_rejected(self):
        with self.assertRaises(SystemExit):
            self.parse("192.168.1.1", "--port", "65536")

    def test_non_finite_timeout_is_rejected(self):
        with self.assertRaises(SystemExit):
            self.parse("192.168.1.1", "--timeout", "nan")

    def test_concurrency_defaults_to_ten_and_accepts_a_positive_worker_count(self):
        self.assertEqual(self.parse("192.168.1.1").concurrency, 10)
        self.assertEqual(self.parse("192.168.1.1", "--concurrency", "4").concurrency, 4)

    def test_concurrency_rejects_zero_non_integer_and_values_over_limit(self):
        for value in ("0", "-1", "many", "129"):
            with self.subTest(value=value), self.assertRaises(SystemExit):
                self.parse("192.168.1.1", "--concurrency", value)

    def test_communication_commands_parse_ipv4_and_timeout_options(self):
        tcp = self.parse(
            "connect", "example.com", "80", "--connect-timeout", "2",
            "--receive-timeout", "5",
            "--source-address", "127.0.0.1", "--source-port", "50000",
        )
        udp = self.parse("udp-listen", "4444", "--bind-address", "127.0.0.1")
        self.assertEqual((tcp.command, tcp.host, tcp.port, tcp.timeout),
                         ("connect", "example.com", 80, 30.0))
        self.assertEqual((tcp.connect_timeout, tcp.receive_timeout), (2.0, 5.0))
        self.assertEqual((tcp.source_address, tcp.source_port), ("127.0.0.1", 50000))
        self.assertEqual((udp.command, udp.port, udp.bind_address),
                         ("udp-listen", 4444, "127.0.0.1"))
        self.assertFalse(tcp.verbose)
        self.assertTrue(self.parse("connect", "127.0.0.1", "80", "--verbose").verbose)

    def test_communication_commands_reject_invalid_ports_addresses_and_timeouts(self):
        invalid_commands = (
            ("connect", "127.0.0.1", "0"),
            ("listen", "65536"),
            ("udp-connect", "127.0.0.1", "53", "--source-port", "65536"),
            ("udp-listen", "53", "--bind-address", "::1"),
            ("connect", "127.0.0.1", "80", "--timeout", "nan"),
        )
        for command in invalid_commands:
            with self.subTest(command=command), self.assertRaises(SystemExit):
                self.parse(*command)

    def test_source_port_help_mentions_privileged_port_requirement(self):
        for command in ("connect", "udp-connect"):
            with self.subTest(command=command):
                output = StringIO()
                with patch.object(sys, "argv", ["main.py", command, "--help"]):
                    with redirect_stdout(output), self.assertRaises(SystemExit) as raised:
                        parse_args()
                self.assertEqual(raised.exception.code, 0)
                self.assertIn("1-1023", output.getvalue())
                self.assertIn("root", output.getvalue())
                self.assertIn("CAP_NET_BIND_SERVICE", output.getvalue())

    def test_default_help_option_works(self):
        output = StringIO()
        with patch.object(sys, "argv", ["main.py", "--help"]):
            with redirect_stdout(output), self.assertRaises(SystemExit) as raised:
                parse_args()
        self.assertEqual(raised.exception.code, 0)
        self.assertIn("--help", output.getvalue())

    def test_update_operation_does_not_require_target(self):
        args = self.parse("--update-knowledge")
        self.assertTrue(args.update_knowledge)
        self.assertIsNone(args.target)

    def test_os_fingerprint_option_is_opt_in(self):
        self.assertFalse(self.parse("192.168.1.1").os_fingerprint)
        self.assertTrue(self.parse("192.168.1.1", "--os-fingerprint").os_fingerprint)


class DocumentationTests(unittest.TestCase):
    def test_readme_warns_about_udp_amplification_and_authorized_scope(self):
        readme = (Path(__file__).resolve().parents[2] / "README.md").read_text(
            encoding="utf-8"
        )
        limitations = readme.split("## Interpretação e limitações", 1)[1].split(
            "## Testes", 1
        )[0]
        self.assertIn("amplif", limitations.lower())
        for service in ("DNS", "NTP", "memcached"):
            self.assertIn(service, limitations)
        self.assertIn("autorizad", limitations.lower())


class TcpProbeTests(unittest.TestCase):
    @patch("discovery.tcp.socket.create_connection")
    def test_successful_connection_is_open(self, create_connection):
        create_connection.return_value = MagicMock()
        result = scan_port("192.168.1.1", 443)
        self.assertEqual(result.state, "open")

    @patch("discovery.tcp.socket.create_connection", side_effect=ConnectionRefusedError)
    def test_refused_connection_is_closed(self, _create_connection):
        result = scan_port("192.168.1.1", 443)
        self.assertEqual(result.state, "closed")

    @patch("discovery.tcp.socket.create_connection", side_effect=socket.timeout)
    def test_timeout_is_unknown(self, _create_connection):
        result = scan_port("192.168.1.1", 443)
        self.assertEqual(result.state, "unknown")
        self.assertEqual(result.detail, "connection timed out")
        self.assertEqual(result.reason, "timeout")

    @patch("discovery.tcp.socket.create_connection", side_effect=ConnectionResetError("reset"))
    def test_connection_reset_is_unknown_with_distinct_reason(self, _create_connection):
        result = scan_port("192.168.1.1", 443)
        self.assertEqual(result.state, "unknown")
        self.assertEqual(result.reason, "connection_reset")
        self.assertIn("reset", result.detail)

    @patch("discovery.tcp.socket.create_connection", side_effect=OSError("network unreachable"))
    def test_socket_error_is_unknown_with_distinct_reason(self, _create_connection):
        result = scan_port("192.168.1.1", 443)
        self.assertEqual(result.state, "unknown")
        self.assertEqual(result.reason, "socket_error")
        self.assertIn("network unreachable", result.detail)


class DescriptorExhaustionProbeTests(unittest.TestCase):
    """EMFILE/ENFILE describes the scanner, not the port state.

    The probes convert ordinary socket errors into ``unknown``/``socket_error``
    results, but file-descriptor exhaustion must be re-raised so the
    orchestrator can report it with actionable guidance (AGENTS.md §4.2).
    """

    @patch("discovery.tcp.socket.create_connection")
    def test_tcp_probe_reraises_descriptor_exhaustion(self, create_connection):
        for error_number in (errno.EMFILE, errno.ENFILE):
            with self.subTest(errno=error_number):
                create_connection.side_effect = OSError(
                    error_number, os.strerror(error_number)
                )
                with self.assertRaises(OSError) as raised:
                    scan_port("192.168.1.1", 443)
                self.assertEqual(raised.exception.errno, error_number)

    @patch("discovery.tcp.socket.create_connection")
    def test_tcp_probe_keeps_reporting_other_socket_errors_as_port_state(
        self, create_connection
    ):
        create_connection.side_effect = OSError(
            errno.ENETUNREACH, os.strerror(errno.ENETUNREACH)
        )
        result = scan_port("192.168.1.1", 443)
        self.assertEqual(result.state, "unknown")
        self.assertEqual(result.reason, "socket_error")

    @patch("discovery.udp.socket.socket")
    def test_udp_probe_reraises_descriptor_exhaustion_on_socket_creation(
        self, socket_factory
    ):
        socket_factory.side_effect = OSError(errno.EMFILE, os.strerror(errno.EMFILE))
        with self.assertRaises(OSError) as raised:
            scan_udp_port("192.168.1.1", 53)
        self.assertEqual(raised.exception.errno, errno.EMFILE)

    @patch("discovery.udp.socket.socket")
    def test_udp_probe_reraises_descriptor_exhaustion_during_send(
        self, socket_factory
    ):
        sock = MagicMock()
        socket_factory.return_value.__enter__.return_value = sock
        sock.send.side_effect = OSError(errno.ENFILE, os.strerror(errno.ENFILE))
        with self.assertRaises(OSError) as raised:
            scan_udp_port("192.168.1.1", 53)
        self.assertEqual(raised.exception.errno, errno.ENFILE)

    @patch("discovery.udp.socket.socket")
    def test_udp_probe_keeps_reporting_other_socket_errors_as_port_state(
        self, socket_factory
    ):
        sock = MagicMock()
        socket_factory.return_value.__enter__.return_value = sock
        sock.send.side_effect = OSError(errno.EHOSTUNREACH, os.strerror(errno.EHOSTUNREACH))
        result = scan_udp_port("192.168.1.1", 53)
        self.assertEqual(result.state, "unknown")
        self.assertEqual(result.reason, "socket_error")


class UdpProbeTests(unittest.TestCase):
    @patch("discovery.udp.socket.socket")
    def test_udp_response_is_open(self, socket_factory):
        sock = MagicMock()
        socket_factory.return_value.__enter__.return_value = sock
        sock.recvfrom.return_value = (b"response", ("192.168.1.1", 53))
        result = scan_udp_port("192.168.1.1", 53)
        self.assertEqual(result.state, "open")

    @patch("discovery.udp.socket.socket")
    def test_udp_timeout_is_ambiguous(self, socket_factory):
        sock = MagicMock()
        socket_factory.return_value.__enter__.return_value = sock
        sock.recvfrom.side_effect = socket.timeout
        result = scan_udp_port("192.168.1.1", 53)
        self.assertEqual(result.state, "open|filtered")
        self.assertEqual(result.reason, "timeout")

    @patch("discovery.udp.socket.socket")
    def test_icmp_port_unreachable_is_closed(self, socket_factory):
        sock = MagicMock()
        socket_factory.return_value.__enter__.return_value = sock
        sock.recvfrom.side_effect = ConnectionRefusedError
        result = scan_udp_port("192.168.1.1", 53)
        self.assertEqual(result.state, "closed")

    @patch("discovery.udp.socket.socket")
    def test_udp_connection_reset_is_unknown(self, socket_factory):
        sock = MagicMock()
        socket_factory.return_value.__enter__.return_value = sock
        sock.recvfrom.side_effect = ConnectionResetError("reset")
        result = scan_udp_port("192.168.1.1", 53)
        self.assertEqual(result.state, "unknown")
        self.assertEqual(result.reason, "connection_reset")

    @patch("discovery.udp.socket.socket")
    def test_udp_socket_error_is_unknown(self, socket_factory):
        sock = MagicMock()
        socket_factory.return_value.__enter__.return_value = sock
        sock.recvfrom.side_effect = OSError("network unreachable")
        result = scan_udp_port("192.168.1.1", 53)
        self.assertEqual(result.state, "unknown")
        self.assertEqual(result.reason, "socket_error")

    def test_unknown_result_may_have_no_reason(self):
        result = ScanResult("192.0.2.1", 53, "udp", "unknown")
        self.assertIsNone(result.reason)

    def test_scan_result_rejects_unsupported_reason(self):
        with self.assertRaises(ValueError):
            ScanResult("192.0.2.1", 53, "udp", "unknown", reason="closed")

    def test_scan_result_validates_host(self):
        for invalid in ("", "   ", "\t"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                ScanResult(invalid, 80, "tcp", "open")

    def test_scan_result_validates_port(self):
        for invalid in (0, -1, 65536, True, False, "80"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                ScanResult("192.0.2.1", invalid, "tcp", "open")  # type: ignore[arg-type]

    def test_scan_result_validates_protocol(self):
        for invalid in ("icmp", "sctp", "http", ""):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                ScanResult("192.0.2.1", 80, invalid, "open")  # type: ignore[arg-type]

    def test_scan_result_validates_state(self):
        for invalid in ("filtered", "up", "down", ""):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                ScanResult("192.0.2.1", 80, "tcp", invalid)  # type: ignore[arg-type]


class ScanFlowTests(unittest.TestCase):
    """Scan text output, including escaping of probe detail in verbose mode."""

    def _run(self, args, outcomes=None):
        stdout, stderr = StringIO(), StringIO()
        with (
            patch.object(main, "parse_args", return_value=args),
            patch.object(scan_cmd, "resolve_ipv4", return_value=("127.0.0.1",)),
            patch.object(scan_cmd, "run_probe_jobs"),
            patch.object(main, "show_banner"),
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            scan_cmd.run_probe_jobs.return_value = iter(outcomes or ())
            status = main.main()
        return status, stdout.getvalue(), stderr.getvalue()

    def _args(self, verbose=False):
        return Namespace(
            command=None,
            target="127.0.0.1",
            port=9,
            timeout=1.0,
            concurrency=10,
            mode="tcp",
            profile="default",
            update_knowledge=False,
            os_fingerprint=False,
            verbose=verbose,
            format="text",
        )

    def test_verbose_detail_is_escaped_in_scan_text_output(self):
        # SEC6-002: control characters in detail must not reach the terminal.
        outcomes = (
            (
                "127.0.0.1",
                9,
                ScanResult("127.0.0.1", 9, "tcp", "closed", detail="reset\x1b[31m"),
            ),
        )
        status, stdout, _stderr = self._run(self._args(verbose=True), outcomes)
        self.assertEqual(status, 0)
        self.assertIn("detail: reset\\x1b[31m", stdout)
        self.assertNotIn("\x1b", stdout)


if __name__ == "__main__":
    unittest.main()
