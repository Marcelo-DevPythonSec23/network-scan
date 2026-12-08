"""Tests for evidence-based TCP service identification and its CLI integration."""

import errno
import os
import socket
import sys
import threading
import unittest
from argparse import Namespace
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from unittest.mock import patch

import main
from CLI.commands import services as services_cmd
from CLI.parser import (
    DEFAULT_SERVICE_PORTS,
    MAX_SERVICE_TIMEOUT,
    parse_args,
)
from fingerprint.service import (
    MAX_BANNER_BYTES,
    MAX_BANNER_PREVIEW,
    BannerTimeout,
    ServiceEvidence,
    ServiceIdentification,
    grab_banner,
    identify_service,
)


class ServiceParserTests(unittest.TestCase):
    def parse(self, *arguments: str):
        with patch.object(sys, "argv", ["main.py", *arguments]):
            with redirect_stderr(StringIO()):
                return parse_args()

    def test_services_defaults(self):
        args = self.parse("services", "127.0.0.1")
        self.assertEqual(args.command, "services")
        self.assertEqual(args.target, "127.0.0.1")
        self.assertEqual(args.ports, DEFAULT_SERVICE_PORTS)
        self.assertEqual(args.timeout, 2.0)
        self.assertEqual(args.concurrency, 10)
        self.assertFalse(args.verbose)

    def test_services_accepts_explicit_options_and_deduplicates_ports(self):
        args = self.parse(
            "services", "example.com", "--ports", "22,443,22",
            "--timeout", "5", "--concurrency", "4", "-v",
        )
        self.assertEqual(args.ports, (22, 443))
        self.assertEqual(args.timeout, 5.0)
        self.assertEqual(args.concurrency, 4)
        self.assertTrue(args.verbose)

    def test_services_rejects_timeout_above_the_cap(self):
        with self.assertRaises(SystemExit):
            self.parse(
                "services", "127.0.0.1", "--timeout", str(MAX_SERVICE_TIMEOUT + 1)
            )

    def test_services_accepts_timeout_at_the_cap(self):
        args = self.parse(
            "services", "127.0.0.1", "--timeout", str(MAX_SERVICE_TIMEOUT)
        )
        self.assertEqual(args.timeout, MAX_SERVICE_TIMEOUT)

    def test_services_rejects_invalid_targets_modes_and_ports(self):
        cases = (
            ("services", "::1"),
            ("services", "http://example.com"),
            ("services", "127.0.0.1", "--ports", "0"),
            ("services", "127.0.0.1", "--ports", "80,"),
            ("services", "127.0.0.1", "--concurrency", "129"),
        )
        for arguments in cases:
            with self.subTest(arguments=arguments), self.assertRaises(SystemExit):
                self.parse(*arguments)


class IdentifyServiceTests(unittest.TestCase):
    def identify(self, banner, timeout=1.0):
        with patch("fingerprint.service.grab_banner", return_value=banner):
            return identify_service("127.0.0.1", 22, timeout)

    def test_ssh_banner_is_identified_with_high_confidence(self):
        result = self.identify(b"SSH-2.0-OpenSSH_9.6\r\n")
        self.assertEqual(result.state, "identified")
        self.assertEqual(result.service, "ssh")
        self.assertEqual(result.confidence, "high")
        self.assertIn("SSH-2.0-OpenSSH_9.6", result.evidence[0].observation)

    def test_tls_handshake_record_is_identified(self):
        result = self.identify(b"\x16\x03\x03\x00\x40")
        self.assertEqual((result.service, result.confidence), ("tls", "high"))
        self.assertIn("0x16 0x03", result.evidence[0].observation)

    def test_protocol_specific_markers_are_high_confidence(self):
        cases = (
            (b"RFB 003.008\n", "vnc"),
            (b"AMQP\x00\x00\x09\x01", "amqp"),
        )
        for banner, service in cases:
            with self.subTest(service=service):
                result = self.identify(banner)
                self.assertEqual((result.service, result.confidence), (service, "high"))

    def test_text_greetings_are_identified_with_medium_confidence(self):
        cases = (
            (b"220 mail.example ESMTP Postfix\r\n", "smtp"),
            (b"220 FTP server (vsFTPd 3.0.5) ready.\r\n", "ftp"),
            (b"* OK [CAPABILITY IMAP4rev1] ready\r\n", "imap"),
            (b"+OK POP3 server ready\r\n", "pop3"),
            (b"\x0a5.7.44\x00\x00\x00mysql_native_password", "mysql"),
        )
        for banner, service in cases:
            with self.subTest(service=service):
                result = self.identify(banner)
                self.assertEqual(result.service, service)
                self.assertEqual(result.confidence, "medium")

    def test_unrecognized_banner_stays_unidentified(self):
        result = self.identify(b"HELLO from an unknown service\r\n")
        self.assertEqual(result.state, "unidentified")
        self.assertIsNone(result.service)
        self.assertIsNone(result.confidence)
        self.assertIn("unrecognized banner", result.evidence[0].observation)

    def test_peer_close_is_reported_separately_from_a_read_timeout(self):
        result = self.identify(b"", timeout=0.5)
        self.assertEqual(result.state, "unidentified")
        self.assertIn("peer closed before sending a banner", result.evidence[0].observation)

    def test_read_timeout_after_connect_stays_unidentified(self):
        with patch(
            "fingerprint.service.grab_banner",
            side_effect=BannerTimeout("no banner within 0.5s (read timeout)"),
        ):
            result = identify_service("127.0.0.1", 22, 0.5)
        self.assertEqual(result.state, "unidentified")
        self.assertIn("read timeout", result.evidence[0].observation)

    def test_confidence_low_is_rejected_by_the_model(self):
        with self.assertRaises(ValueError):
            ServiceIdentification(
                "127.0.0.1", 22, "tcp", "identified", "ssh", "low",
                evidence=(ServiceEvidence("banner", "x"),),
            )

    def test_banner_preview_is_bounded(self):
        result = self.identify(b"X" * (MAX_BANNER_PREVIEW + 50) + b"\n")
        observation = result.evidence[0].observation
        self.assertIn("...", observation)
        self.assertLess(len(observation), MAX_BANNER_PREVIEW + 100)

    def test_connection_refused_is_unreachable(self):
        with patch(
            "fingerprint.service.grab_banner", side_effect=ConnectionRefusedError()
        ):
            result = identify_service("127.0.0.1", 9, 1.0)
        self.assertEqual(result.state, "unreachable")
        self.assertIn("refused", result.evidence[0].observation)

    def test_connect_timeout_is_unreachable(self):
        with patch(
            "fingerprint.service.grab_banner", side_effect=socket.timeout("timed out")
        ):
            result = identify_service("127.0.0.1", 9, 0.5)
        self.assertEqual(result.state, "unreachable")
        self.assertIn("no connection within 0.5s", result.evidence[0].observation)

    def test_file_descriptor_exhaustion_is_reraised(self):
        for error_number in (errno.EMFILE, errno.ENFILE):
            with self.subTest(error_number=error_number):
                error = OSError(error_number, os.strerror(error_number))
                with patch("fingerprint.service.grab_banner", side_effect=error):
                    with self.assertRaises(OSError) as raised:
                        identify_service("127.0.0.1", 22, 1.0)
                self.assertEqual(raised.exception.errno, error_number)

    def test_every_result_carries_limitations(self):
        for banner in (b"SSH-2.0-x\r\n", b"", b"unknown\r\n"):
            with self.subTest(banner=banner):
                result = self.identify(banner)
                self.assertTrue(result.limitations)
                self.assertTrue(
                    any("passive banner" in item for item in result.limitations)
                )


class ServiceModelTests(unittest.TestCase):
    def test_identified_requires_service_confidence_and_evidence(self):
        with self.assertRaises(ValueError):
            ServiceIdentification("127.0.0.1", 22, "tcp", "identified")
        with self.assertRaises(ValueError):
            ServiceIdentification(
                "127.0.0.1", 22, "tcp", "identified", "ssh", "high"
            )

    def test_non_identified_cannot_claim_a_service(self):
        with self.assertRaises(ValueError):
            ServiceIdentification(
                "127.0.0.1", 22, "tcp", "unidentified", "ssh", None,
                evidence=(ServiceEvidence("banner", "x"),),
            )

    def test_invalid_fields_are_rejected(self):
        with self.assertRaises(ValueError):
            ServiceIdentification("", 22)
        with self.assertRaises(ValueError):
            ServiceIdentification("127.0.0.1", 0)
        with self.assertRaises(ValueError):
            ServiceIdentification("127.0.0.1", 22, "udp")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            ServiceEvidence("", "x")


class GrabBannerLoopbackTests(unittest.TestCase):
    def _serve(self, payload: bytes, close_after: bool = True):
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]

        def serve() -> None:
            try:
                connection, _ = listener.accept()
                with connection:
                    if payload:
                        connection.sendall(payload)
                    if not close_after:
                        # Wait long enough for the probe's read timeout to fire.
                        connection.settimeout(2.0)
                        try:
                            connection.recv(1)
                        except OSError:
                            pass
            finally:
                listener.close()

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        return port, thread

    def test_grab_banner_reads_a_loopback_banner(self):
        port, thread = self._serve(b"SSH-2.0-Test\r\n")
        try:
            self.assertEqual(grab_banner("127.0.0.1", port, 2.0), b"SSH-2.0-Test\r\n")
        finally:
            thread.join(timeout=2.0)

    def test_grab_banner_respects_max_bytes(self):
        port, thread = self._serve(b"A" * (MAX_BANNER_BYTES + 100))
        try:
            self.assertEqual(
                len(grab_banner("127.0.0.1", port, 2.0, max_bytes=32)), 32
            )
        finally:
            thread.join(timeout=2.0)

    def test_grab_banner_returns_empty_when_the_peer_closes(self):
        port, thread = self._serve(b"")
        try:
            self.assertEqual(grab_banner("127.0.0.1", port, 0.2), b"")
        finally:
            thread.join(timeout=2.0)

    def test_grab_banner_raises_banner_timeout_for_a_silent_peer(self):
        port, thread = self._serve(b"", close_after=False)
        try:
            with self.assertRaises(BannerTimeout):
                grab_banner("127.0.0.1", port, 0.2)
        finally:
            thread.join(timeout=2.0)


class ServiceFlowTests(unittest.TestCase):
    def _run(self, args):
        args.verbose = getattr(args, "verbose", False)
        stdout, stderr = StringIO(), StringIO()
        with (
            patch.object(main, "parse_args", return_value=args),
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            status = main.main()
        return status, stdout.getvalue(), stderr.getvalue()

    def _args(self, **values):
        defaults = {
            "command": "services",
            "target": "127.0.0.1",
            "ports": (22, 80),
            "timeout": 1.0,
            "concurrency": 10,
            "verbose": False,
        }
        defaults.update(values)
        return Namespace(**defaults)

    def _results(self):
        return {
            22: ServiceIdentification(
                "127.0.0.1", 22, "tcp", "identified", "ssh", "high",
                evidence=(ServiceEvidence("banner", "observed: SSH-2.0-Test"),),
            ),
            80: ServiceIdentification(
                "127.0.0.1", 80, "tcp", "unidentified",
                evidence=(ServiceEvidence("banner", "no banner within 1s"),),
            ),
        }

    def test_flow_prints_evidence_and_summary_in_order(self):
        results = self._results()
        with (
            patch.object(services_cmd, "resolve_ipv4", return_value=("127.0.0.1",)),
            patch.object(
                services_cmd, "identify_service", side_effect=lambda host, port, timeout: results[port]
            ),
        ):
            status, stdout, stderr = self._run(self._args())

        self.assertEqual(status, 0)
        lines = stdout.splitlines()
        self.assertIn("TCP/22: ssh (high confidence) (127.0.0.1)", lines[0])
        self.assertIn("TCP/80: unidentified (127.0.0.1)", lines[1])
        self.assertIn("1 service(s) identified out of 2 probed", stderr)

    def test_verbose_shows_limitations(self):
        results = self._results()
        with (
            patch.object(services_cmd, "resolve_ipv4", return_value=("127.0.0.1",)),
            patch.object(
                services_cmd, "identify_service", side_effect=lambda host, port, timeout: results[port]
            ),
        ):
            status, stdout, _stderr = self._run(self._args(verbose=True))

        self.assertEqual(status, 0)
        self.assertIn("limitation: passive banner only", stdout)

    def test_control_characters_in_banners_are_escaped(self):
        result = ServiceIdentification(
            "127.0.0.1", 22, "tcp", "unidentified",
            evidence=(ServiceEvidence("banner", "unrecognized banner: evil\x1b[31m"),),
        )
        with (
            patch.object(services_cmd, "resolve_ipv4", return_value=("127.0.0.1",)),
            patch.object(services_cmd, "identify_service", return_value=result),
        ):
            status, stdout, _stderr = self._run(self._args(ports=(22,)))

        self.assertEqual(status, 0)
        self.assertIn("\\x1b", stdout)
        self.assertNotIn("\x1b", stdout)

    def test_file_descriptor_exhaustion_is_actionable(self):
        error = OSError(errno.EMFILE, os.strerror(errno.EMFILE))
        with (
            patch.object(services_cmd, "resolve_ipv4", return_value=("127.0.0.1",)),
            patch.object(services_cmd, "identify_service", side_effect=error),
        ):
            status, stdout, stderr = self._run(self._args())

        self.assertEqual(status, 1)
        self.assertEqual(stdout, "")
        self.assertIn("too many open files", stderr)
        self.assertIn("0 service(s) identified out of 2 probed", stderr)

    def test_resolution_failure_is_a_configuration_error(self):
        with (
            patch.object(
                services_cmd, "resolve_ipv4", side_effect=socket.gaierror("not found")
            ),
        ):
            status, stdout, stderr = self._run(self._args())

        self.assertEqual(status, 2)
        self.assertEqual(stdout, "")
        self.assertIn("could not resolve", stderr)


if __name__ == "__main__":
    unittest.main()
