"""Tests for HTTP/HTTPS response observation and its CLI integration."""

import errno
import os
import socket
import ssl
import sys
import threading
import unittest
from argparse import Namespace
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import StringIO
from unittest.mock import MagicMock, patch

import main
from CLI.commands import http as http_cmd
from CLI.parser import MAX_HTTP_TIMEOUT, parse_args
from fingerprint.http import (
    MAX_HTTP_HEADERS,
    MAX_HTTP_RESPONSE_BYTES,
    HttpEvidence,
    HttpObservation,
    TlsObservation,
    _connect,
    _read_head,
    observe_http,
    parse_response_head,
    validate_path,
)


class HttpParserTests(unittest.TestCase):
    def parse(self, *arguments: str):
        with patch.object(sys, "argv", ["main.py", *arguments]):
            with redirect_stderr(StringIO()):
                return parse_args()

    def test_http_defaults(self):
        args = self.parse("http", "127.0.0.1")
        self.assertEqual(args.command, "http")
        self.assertEqual(args.target, "127.0.0.1")
        self.assertEqual(args.scheme, "http")
        self.assertIsNone(args.ports)
        self.assertEqual(args.path, "/")
        self.assertEqual(args.timeout, 5.0)
        self.assertEqual(args.concurrency, 10)
        self.assertFalse(args.verbose)

    def test_http_accepts_explicit_options(self):
        args = self.parse(
            "http", "example.com", "--scheme", "https", "--ports", "443,8443",
            "--path", "/status", "--timeout", "7", "--concurrency", "2", "-v",
        )
        self.assertEqual(args.scheme, "https")
        self.assertEqual(args.ports, (443, 8443))
        self.assertEqual(args.path, "/status")
        self.assertEqual(args.timeout, 7.0)
        self.assertEqual(args.concurrency, 2)
        self.assertTrue(args.verbose)

    def test_http_rejects_invalid_scheme_ports_and_timeout(self):
        cases = (
            ("http", "127.0.0.1", "--scheme", "ftp"),
            ("http", "127.0.0.1", "--ports", "0"),
            ("http", "127.0.0.1", "--ports", "443,"),
            ("http", "127.0.0.1", "--timeout", str(MAX_HTTP_TIMEOUT + 1)),
            ("http", "127.0.0.1", "--concurrency", "129"),
            ("http", "::1"),
            ("http", "http://example.com"),
        )
        for arguments in cases:
            with self.subTest(arguments=arguments), self.assertRaises(SystemExit):
                self.parse(*arguments)

    def test_http_accepts_timeout_at_the_cap(self):
        args = self.parse("http", "127.0.0.1", "--timeout", str(MAX_HTTP_TIMEOUT))
        self.assertEqual(args.timeout, MAX_HTTP_TIMEOUT)


class ParseResponseHeadTests(unittest.TestCase):
    def test_parses_status_and_headers(self):
        code, reason, headers = parse_response_head(
            b"HTTP/1.1 204 No Content\r\nServer: lab\r\nX-Test: yes\r\n\r\n"
        )
        self.assertEqual(code, 204)
        self.assertEqual(reason, "No Content")
        self.assertEqual(headers, (("Server", "lab"), ("X-Test", "yes")))

    def test_accepts_http_1_0_without_reason(self):
        code, reason, headers = parse_response_head(b"HTTP/1.0 200\r\n\r\n")
        self.assertEqual((code, reason, headers), (200, None, ()))

    def test_non_http_payload_has_no_status(self):
        self.assertEqual(parse_response_head(b"SSH-2.0-x\r\n"), (None, None, ()))

    def test_header_count_is_bounded(self):
        extra = b"".join(b"H%d: v\r\n" % index for index in range(MAX_HTTP_HEADERS + 20))
        code, _reason, headers = parse_response_head(b"HTTP/1.1 200 OK\r\n" + extra)
        self.assertEqual(code, 200)
        self.assertEqual(len(headers), MAX_HTTP_HEADERS)

    def test_lines_without_a_colon_are_ignored(self):
        code, _reason, headers = parse_response_head(
            b"HTTP/1.1 200 OK\r\nmalformed line\r\nGood: value\r\n\r\n"
        )
        self.assertEqual(code, 200)
        self.assertEqual(headers, (("Good", "value"),))


class ValidatePathTests(unittest.TestCase):
    def test_accepts_printable_paths(self):
        for path in ("/", "/status", "/a%20b?x=1", "/very/deep/path"):
            with self.subTest(path=path):
                self.assertEqual(validate_path(path), path)

    def test_rejects_unsafe_paths(self):
        for path in ("status", "", "/a b", "/a\r\nInjected: 1", "/" + "a" * 3000):
            with self.subTest(path=path):
                with self.assertRaises(ValueError):
                    validate_path(path)


class HttpModelTests(unittest.TestCase):
    def test_observed_requires_a_status_code_and_evidence(self):
        with self.assertRaises(ValueError):
            HttpObservation(
                "127.0.0.1", 80, "http", "observed",
                evidence=(HttpEvidence("response", "HTTP 200"),),
            )
        with self.assertRaises(ValueError):
            HttpObservation("127.0.0.1", 80, "http", "observed", 200)

    def test_unreachable_cannot_carry_a_status(self):
        with self.assertRaises(ValueError):
            HttpObservation(
                "127.0.0.1", 80, "http", "unreachable", 500,
                evidence=(HttpEvidence("tcp_connect", "refused"),),
            )

    def test_plain_http_cannot_carry_tls_data(self):
        with self.assertRaises(ValueError):
            HttpObservation(
                "127.0.0.1", 80, "http", "error",
                tls=TlsObservation("TLSv1.3", "TLS_AES_256_GCM_SHA384"),
                evidence=(HttpEvidence("response", "x"),),
            )

    def test_tls_fingerprint_must_be_a_sha256_digest(self):
        with self.assertRaises(ValueError):
            TlsObservation("TLSv1.3", "cipher", certificate_sha256="abc")


class TlsContextTests(unittest.TestCase):
    def test_tls_context_disables_verification_and_uses_hostname_for_sni(self):
        context = MagicMock()
        wrapped = MagicMock()
        wrapped.cipher.return_value = ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)
        wrapped.version.return_value = "TLSv1.3"
        wrapped.getpeercert.return_value = b"certificate"
        context.wrap_socket.return_value = wrapped
        raw = MagicMock()
        with (
            patch("fingerprint.http.socket.create_connection", return_value=raw),
            patch(
                "fingerprint.http.ssl.create_default_context", return_value=context
            ),
        ):
            sock, tls = _connect("127.0.0.1", 443, 1.0, True, "example.com")

        self.assertIs(sock, wrapped)
        self.assertFalse(context.check_hostname)
        self.assertEqual(context.verify_mode, ssl.CERT_NONE)
        context.wrap_socket.assert_called_once_with(raw, server_hostname="example.com")
        self.assertEqual(tls.version, "TLSv1.3")
        self.assertEqual(tls.cipher, "TLS_AES_256_GCM_SHA384")
        self.assertEqual(len(tls.certificate_sha256), 64)

    def test_ip_literals_are_not_used_as_sni(self):
        context = MagicMock()
        wrapped = MagicMock()
        wrapped.cipher.return_value = ("cipher", "TLSv1.2", 128)
        wrapped.version.return_value = "TLSv1.2"
        wrapped.getpeercert.return_value = None
        context.wrap_socket.return_value = wrapped
        with (
            patch(
                "fingerprint.http.socket.create_connection", return_value=MagicMock()
            ),
            patch(
                "fingerprint.http.ssl.create_default_context", return_value=context
            ),
        ):
            _sock, tls = _connect("127.0.0.1", 443, 1.0, True, "127.0.0.1")

        context.wrap_socket.assert_called_once_with(
            unittest.mock.ANY, server_hostname=None
        )
        self.assertIsNone(tls.certificate_sha256)


class _HeadHandler(BaseHTTPRequestHandler):
    status = 200
    extra_headers: tuple[tuple[str, str], ...] = ()
    seen_methods: list[str] = []

    def do_HEAD(self) -> None:  # noqa: N802 (stdlib naming)
        type(self).seen_methods.append(self.command)
        self.send_response(self.status)
        for name, value in self.extra_headers:
            self.send_header(name, value)
        self.end_headers()

    def log_message(self, *args: object) -> None:
        pass


def _serve(handler_class) -> tuple[ThreadingHTTPServer, threading.Thread]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_class)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


class ObserveLoopbackTests(unittest.TestCase):
    def test_observed_response_over_plain_http(self):
        class Handler(_HeadHandler):
            extra_headers = (("Server", "lab"), ("X-Test", "yes"))
            seen_methods = []

        server, thread = _serve(Handler)
        try:
            result = observe_http("127.0.0.1", server.server_port, timeout=3.0)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3.0)

        self.assertEqual(result.state, "observed")
        self.assertEqual(result.status_code, 200)
        self.assertEqual(dict(result.headers)["Server"], "lab")
        self.assertIsNone(result.tls)
        self.assertEqual(Handler.seen_methods, ["HEAD"])
        self.assertIn("redirects are not followed", result.limitations)

    def test_redirect_is_reported_not_followed(self):
        class Handler(_HeadHandler):
            status = 301
            extra_headers = (("Location", "http://example.invalid/next"),)

        server, thread = _serve(Handler)
        try:
            result = observe_http("127.0.0.1", server.server_port, timeout=3.0)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3.0)

        self.assertEqual(result.status_code, 301)
        self.assertEqual(dict(result.headers)["Location"], "http://example.invalid/next")

    def test_non_http_response_is_an_error_not_an_observation(self):
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]

        def serve() -> None:
            try:
                connection, _ = listener.accept()
                with connection:
                    connection.recv(1024)
                    connection.sendall(b"SSH-2.0-not-http\r\n")
            finally:
                listener.close()

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            result = observe_http("127.0.0.1", port, timeout=2.0)
        finally:
            thread.join(timeout=2.0)

        self.assertEqual(result.state, "error")
        self.assertIn("no HTTP status line", result.evidence[0].observation)


class ObserveFailureTests(unittest.TestCase):
    def test_connection_refused_is_unreachable(self):
        with patch(
            "fingerprint.http.socket.create_connection",
            side_effect=ConnectionRefusedError(),
        ):
            result = observe_http("127.0.0.1", 9, timeout=1.0)
        self.assertEqual(result.state, "unreachable")
        self.assertIn("refused", result.evidence[0].observation)

    def test_connect_timeout_is_unreachable(self):
        with patch(
            "fingerprint.http.socket.create_connection",
            side_effect=socket.timeout("timed out"),
        ):
            result = observe_http("127.0.0.1", 9, timeout=0.5)
        self.assertEqual(result.state, "unreachable")
        self.assertIn("no connection within 0.5s", result.evidence[0].observation)

    def test_invalid_path_is_rejected_before_connecting(self):
        with patch("fingerprint.http.socket.create_connection") as connect:
            result = observe_http("127.0.0.1", 80, path="no-slash")
        self.assertEqual(result.state, "error")
        self.assertIn("invalid request", result.evidence[0].observation)
        connect.assert_not_called()

    def test_file_descriptor_exhaustion_is_reraised(self):
        for error_number in (errno.EMFILE, errno.ENFILE):
            with self.subTest(error_number=error_number):
                error = OSError(error_number, os.strerror(error_number))
                with patch(
                    "fingerprint.http.socket.create_connection", side_effect=error
                ):
                    with self.assertRaises(OSError) as raised:
                        observe_http("127.0.0.1", 80, timeout=1.0)
                self.assertEqual(raised.exception.errno, error_number)

    def test_https_observation_records_tls_and_limitation(self):
        class FakeSocket:
            def __init__(self, payload: bytes) -> None:
                self.payload = payload
                self.sent = b""
                self.closed = False

            def __enter__(self):
                return self

            def __exit__(self, *exc_info) -> None:
                self.closed = True

            def sendall(self, data: bytes) -> None:
                self.sent += data

            def recv(self, size: int) -> bytes:
                chunk, self.payload = self.payload[:size], self.payload[size:]
                return chunk

        fake = FakeSocket(b"HTTP/1.1 200 OK\r\nServer: tls-lab\r\n\r\n")
        tls = TlsObservation("TLSv1.3", "TLS_AES_256_GCM_SHA384", "a" * 64)
        with patch("fingerprint.http._connect", return_value=(fake, tls)):
            result = observe_http(
                "127.0.0.1", 443, tls=True, timeout=2.0, server_hostname="lab.example"
            )

        self.assertEqual(result.state, "observed")
        self.assertEqual(result.scheme, "https")
        self.assertEqual(result.tls, tls)
        self.assertTrue(
            any("certificate chain is not validated" in item for item in result.limitations)
        )
        self.assertTrue(fake.sent.startswith(b"HEAD / HTTP/1.0\r\n"))
        self.assertIn(b"Host: lab.example\r\n", fake.sent)


class ReadHeadTests(unittest.TestCase):
    def test_read_stops_after_the_blank_line(self):
        class FakeSocket:
            payload = b"HTTP/1.1 200 OK\r\nA: b\r\n\r\nBODY"

            def recv(self, size: int) -> bytes:
                chunk, self.payload = self.payload[:size], self.payload[size:]
                return chunk

        data = _read_head(FakeSocket(), MAX_HTTP_RESPONSE_BYTES)
        self.assertEqual(data, b"HTTP/1.1 200 OK\r\nA: b\r\n\r\n")

    def test_read_is_bounded(self):
        class EndlessSocket:
            def recv(self, size: int) -> bytes:
                return b"A" * size

        self.assertEqual(len(_read_head(EndlessSocket(), 10)), 10)


class HttpFlowTests(unittest.TestCase):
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
            "command": "http",
            "target": "127.0.0.1",
            "scheme": "http",
            "ports": (80,),
            "path": "/",
            "timeout": 1.0,
            "concurrency": 10,
            "verbose": False,
        }
        defaults.update(values)
        return Namespace(**defaults)

    def test_flow_prints_status_and_summary(self):
        result = HttpObservation(
            "127.0.0.1", 80, "http", "observed", 200, "OK",
            headers=(("Server", "lab"),),
            evidence=(
                HttpEvidence("request", "HEAD / HTTP/1.0"),
                HttpEvidence("response", "HTTP 200 OK"),
            ),
        )
        with (
            patch.object(http_cmd, "resolve_ipv4", return_value=("127.0.0.1",)),
            patch.object(http_cmd, "observe_http", return_value=result),
        ):
            status, stdout, stderr = self._run(self._args())

        self.assertEqual(status, 0)
        self.assertIn("HTTP/80: 200 OK (127.0.0.1)", stdout)
        self.assertIn("1 HTTP response(s) observed out of 1 probed", stderr)

    def test_https_verbose_shows_headers_tls_and_limitations(self):
        result = HttpObservation(
            "127.0.0.1", 443, "https", "observed", 200, "OK",
            headers=(("Server", "lab"),),
            tls=TlsObservation("TLSv1.3", "TLS_AES_256_GCM_SHA384", "b" * 64),
            evidence=(HttpEvidence("response", "HTTP 200 OK"),),
            limitations=("redirects are not followed", "certificate chain is not validated"),
        )
        with (
            patch.object(http_cmd, "resolve_ipv4", return_value=("127.0.0.1",)),
            patch.object(http_cmd, "observe_http", return_value=result),
        ):
            status, stdout, _stderr = self._run(
                self._args(scheme="https", ports=(443,), verbose=True)
            )

        self.assertEqual(status, 0)
        self.assertIn("header: Server: lab", stdout)
        self.assertIn("tls (observed, not validated): TLSv1.3", stdout)
        self.assertIn("limitation: certificate chain is not validated", stdout)

    def test_observed_https_marks_the_certificate_as_unvalidated_without_verbose(self):
        result = HttpObservation(
            "127.0.0.1", 443, "https", "observed", 200, "OK",
            tls=TlsObservation("TLSv1.3", "TLS_AES_256_GCM_SHA384", "c" * 64),
            evidence=(HttpEvidence("response", "HTTP 200 OK"),),
            limitations=("redirects are not followed", "certificate chain is not validated"),
        )
        with (
            patch.object(http_cmd, "resolve_ipv4", return_value=("127.0.0.1",)),
            patch.object(http_cmd, "observe_http", return_value=result),
        ):
            status, stdout, _stderr = self._run(
                self._args(scheme="https", ports=(443,), verbose=False)
            )

        self.assertEqual(status, 0)
        self.assertIn("[cert not validated]", stdout)

    def test_default_port_follows_the_explicit_scheme(self):
        result = HttpObservation(
            "127.0.0.1", 443, "https", "unreachable",
            evidence=(HttpEvidence("tcp_connect", "connection refused"),),
        )
        with (
            patch.object(http_cmd, "resolve_ipv4", return_value=("127.0.0.1",)),
            patch.object(http_cmd, "observe_http", return_value=result) as probe,
        ):
            status, _stdout, _stderr = self._run(
                self._args(scheme="https", ports=None)
            )

        self.assertEqual(status, 0)
        self.assertEqual(probe.call_args.args[1], 443)

    def test_control_characters_in_headers_are_escaped(self):
        result = HttpObservation(
            "127.0.0.1", 80, "http", "observed", 200, "OK",
            headers=(("X-Evil", "a\x1b[31m"),),
            evidence=(HttpEvidence("response", "HTTP 200 OK"),),
        )
        with (
            patch.object(http_cmd, "resolve_ipv4", return_value=("127.0.0.1",)),
            patch.object(http_cmd, "observe_http", return_value=result),
        ):
            status, stdout, _stderr = self._run(self._args(verbose=True))

        self.assertEqual(status, 0)
        self.assertIn("\\x1b", stdout)
        self.assertNotIn("\x1b", stdout)

    def test_file_descriptor_exhaustion_is_actionable(self):
        error = OSError(errno.EMFILE, os.strerror(errno.EMFILE))
        with (
            patch.object(http_cmd, "resolve_ipv4", return_value=("127.0.0.1",)),
            patch.object(http_cmd, "observe_http", side_effect=error),
        ):
            status, stdout, stderr = self._run(self._args())

        self.assertEqual(status, 1)
        self.assertEqual(stdout, "")
        self.assertIn("too many open files", stderr)
        self.assertIn("0 HTTP response(s) observed out of 1 probed", stderr)

    def test_resolution_failure_is_a_configuration_error(self):
        with patch.object(http_cmd, "resolve_ipv4", side_effect=socket.gaierror("not found")):
            status, stdout, stderr = self._run(self._args())

        self.assertEqual(status, 2)
        self.assertEqual(stdout, "")
        self.assertIn("could not resolve", stderr)


if __name__ == "__main__":
    unittest.main()
