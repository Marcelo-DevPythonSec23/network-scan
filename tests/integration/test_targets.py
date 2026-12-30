"""Tests for target validation and DNS-to-IPv4 resolution."""

import errno
import os
import resource
import select
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from argparse import Namespace
from contextlib import redirect_stderr, redirect_stdout
from concurrent.futures import Future
from io import StringIO
from types import SimpleNamespace
from unittest.mock import MagicMock, call, patch

import main
from CLI.engine import run_probe_jobs
from CLI.commands import communication as communication_cmd
from CLI.commands import knowledge as knowledge_cmd
from CLI.parser import parse_args
from discovery.dns import resolve_ipv4
from discovery.result import ScanResult
from knowledge.models import PortEntry
from knowledge.database import KnowledgeDatabase
from knowledge.repository import PortRepository


class TargetValidationTests(unittest.TestCase):
    def parse_target(self, target: str) -> str:
        with patch.object(sys, "argv", ["main.py", target]):
            with redirect_stderr(StringIO()):
                return parse_args().target

    def test_accepts_hostname(self):
        self.assertEqual(self.parse_target("www.example.com"), "www.example.com")

    def test_trailing_dot_hostname_is_normalized(self):
        self.assertEqual(self.parse_target("a.b."), self.parse_target("a.b"))
        self.assertEqual(self.parse_target("exemplo.com."), "exemplo.com")

    def test_trailing_dot_ipv4_remains_rejected(self):
        with self.assertRaises(SystemExit):
            self.parse_target("10.0.0.1.")

    def test_accepts_ipv4(self):
        self.assertEqual(self.parse_target("127.0.0.1"), "127.0.0.1")

    def test_rejects_url(self):
        with self.assertRaises(SystemExit):
            self.parse_target("https://example.com")

    def test_rejects_invalid_ipv4(self):
        with self.assertRaises(SystemExit):
            self.parse_target("999.999.999.999")


class DnsResolutionTests(unittest.TestCase):
    def test_ipv4_target_does_not_call_system_resolver(self):
        with patch("discovery.dns.socket.getaddrinfo") as getaddrinfo:
            self.assertEqual(resolve_ipv4("127.0.0.1"), ("127.0.0.1",))
        getaddrinfo.assert_not_called()

    @patch("discovery.dns.socket.getaddrinfo")
    def test_hostname_returns_unique_addresses_in_resolver_order(self, getaddrinfo):
        getaddrinfo.return_value = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.10", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.11", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.10", 0)),
        ]
        self.assertEqual(
            resolve_ipv4("example.com"), ("203.0.113.10", "203.0.113.11")
        )
        getaddrinfo.assert_called_once_with(
            "example.com", None, family=socket.AF_INET, type=socket.SOCK_STREAM
        )

    @patch("discovery.dns.socket.getaddrinfo", return_value=[])
    def test_hostname_empty_records_raises_gaierror(self, _getaddrinfo):
        with self.assertRaises(socket.gaierror):
            resolve_ipv4("example.com")


class MainTargetFlowTests(unittest.TestCase):
    def test_help_does_not_print_startup_banner(self):
        output = StringIO()
        with patch.object(sys, "argv", ["main.py", "--help"]):
            with redirect_stdout(output), self.assertRaises(SystemExit):
                main.main()

        self.assertIn("usage: main.py", output.getvalue())
        self.assertNotIn("NETWORK SCANNER", output.getvalue())

    @patch("CLI.commands.scan.scan_port", return_value=ScanResult("192.0.2.1", 443, "tcp", "open"))
    @patch("CLI.commands.scan.resolve_ipv4", return_value=("192.0.2.1",))
    @patch(
        "main.parse_args",
        return_value=Namespace(
            target="192.0.2.1", port=443, timeout=1.0, mode="tcp",
            profile="default", update_knowledge=False, verbose=False,
            concurrency=10,
        ),
    )
    def test_banner_is_printed_before_scan_results(self, _parse_args, _resolve, _scan):
        output = StringIO()
        with redirect_stdout(output):
            status = main.main()

        self.assertEqual(status, 0)
        self.assertIn("NETWORK SCANNER", output.getvalue())
        self.assertLess(
            output.getvalue().index("NETWORK SCANNER"),
            output.getvalue().index("TCP/443: open"),
        )

    def test_tcp_communication_command_uses_session_and_keeps_banner_off_stdout(self):
        args = Namespace(
            command="connect", host="127.0.0.1", port=80, timeout=3.0,
            connect_timeout=1.5, receive_timeout=4.0,
            source_address=None, source_port=None,
        )
        session = SimpleNamespace(
            remote_endpoint=("127.0.0.1", 80),
            local_endpoint=("127.0.0.1", 40000),
            set_timeout=MagicMock(),
        )
        stdout = StringIO()
        stderr = StringIO()
        with (
            patch("main.parse_args", return_value=args),
            patch("CLI.commands.communication.connect_tcp") as connect,
            patch("CLI.commands.communication.interactive_bridge") as bridge,
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            connect.return_value.__enter__.return_value = session
            status = main.main()

        self.assertEqual(status, 0)
        connect.assert_called_once_with(
            "127.0.0.1", 80, 1.5, source_address=None, source_port=None
        )
        session.set_timeout.assert_called_once_with(4.0)
        bridge.assert_called_once_with(session, 4.0)
        self.assertEqual(stdout.getvalue(), "")
        self.assertIn("NETWORK SCANNER", stderr.getvalue())

    def test_communication_subcommands_dispatch(self):
        # 1. listen
        listen_args = Namespace(
            command="listen", bind_address="127.0.0.1", port=4444, timeout=5.0,
            connect_timeout=None, receive_timeout=None,
        )
        mock_listener = MagicMock()
        mock_listener.getsockname.return_value = ("127.0.0.1", 4444)
        mock_session = MagicMock()
        mock_session.remote_endpoint = ("127.0.0.1", 50000)

        with (
            patch("main.parse_args", return_value=listen_args),
            patch("CLI.commands.communication.tcp_listener") as mock_tcp_l,
            patch("CLI.commands.communication.accept_tcp_session", return_value=mock_session),
            patch("CLI.commands.communication.interactive_bridge") as mock_bridge,
            redirect_stdout(StringIO()),
            redirect_stderr(StringIO()),
        ):
            mock_tcp_l.return_value.__enter__.return_value = mock_listener
            mock_session.__enter__.return_value = mock_session
            self.assertEqual(main.main(), 0)
            mock_bridge.assert_called_once_with(mock_session, 5.0)

        # 2. udp-connect
        udp_c_args = Namespace(
            command="udp-connect", host="127.0.0.1", port=53, timeout=5.0,
            receive_timeout=2.0, source_address=None, source_port=None,
        )
        udp_session = MagicMock()
        udp_session.remote_endpoint = ("127.0.0.1", 53)
        udp_session.local_endpoint = ("127.0.0.1", 50001)

        with (
            patch("main.parse_args", return_value=udp_c_args),
            patch("CLI.commands.communication.connect_udp") as mock_udp_c,
            patch("CLI.commands.communication.interactive_bridge") as mock_bridge,
            redirect_stdout(StringIO()),
            redirect_stderr(StringIO()),
        ):
            mock_udp_c.return_value.__enter__.return_value = udp_session
            self.assertEqual(main.main(), 0)
            mock_bridge.assert_called_once_with(udp_session, 2.0)

        # 3. udp-listen
        udp_l_args = Namespace(
            command="udp-listen", bind_address="127.0.0.1", port=53, timeout=5.0,
            receive_timeout=None,
        )
        udp_l_session = MagicMock()
        udp_l_session.local_endpoint = ("127.0.0.1", 53)

        with (
            patch("main.parse_args", return_value=udp_l_args),
            patch("CLI.commands.communication.udp_listener") as mock_udp_l,
            patch("CLI.commands.communication.interactive_bridge") as mock_bridge,
            redirect_stdout(StringIO()),
            redirect_stderr(StringIO()),
        ):
            mock_udp_l.return_value.__enter__.return_value = udp_l_session
            self.assertEqual(main.main(), 0)
            mock_bridge.assert_called_once_with(udp_l_session, 5.0)

        # 4. unsupported command
        bad_cmd_args = Namespace(command="invalid-cmd", timeout=1.0)
        with (
            patch("main.parse_args", return_value=bad_cmd_args),
            redirect_stdout(StringIO()),
            redirect_stderr(StringIO()),
        ):
            self.assertEqual(main.main(), 2)

    def test_non_loopback_listeners_warn_before_binding(self):
        warning = (
            "warning: binding to a non-loopback address exposes this listener "
            "to the network"
        )
        for command in ("listen", "udp-listen"):
            with self.subTest(command=command):
                args = Namespace(
                    command=command, bind_address="0.0.0.0", port=4444,
                    timeout=1.0, connect_timeout=None, receive_timeout=None,
                )
                errors = StringIO()
                stderr_at_bind = []
                with (
                    patch("CLI.commands.communication.tcp_listener") as tcp_listener,
                    patch("CLI.commands.communication.udp_listener") as udp_listener,
                    patch("CLI.commands.communication.accept_tcp_session") as accept_session,
                    patch("CLI.commands.communication.interactive_bridge"),
                    redirect_stderr(errors),
                ):
                    if command == "listen":
                        listener_factory = tcp_listener
                        listener = MagicMock()
                        listener.getsockname.return_value = ("0.0.0.0", 4444)
                        listener_factory.return_value.__enter__.return_value = listener
                        session = accept_session.return_value.__enter__.return_value
                        session.remote_endpoint = ("127.0.0.1", 50000)
                    else:
                        listener_factory = udp_listener
                        session = listener_factory.return_value.__enter__.return_value
                        session.local_endpoint = ("0.0.0.0", 4444)

                    def record_stderr_at_bind(*_args):
                        stderr_at_bind.append(errors.getvalue())
                        return listener_factory.return_value

                    listener_factory.side_effect = record_stderr_at_bind
                    status = communication_cmd.run_communication(args)

                self.assertEqual(status, 0)
                self.assertEqual(stderr_at_bind, [warning + "\n"])
                listener_factory.assert_called_once_with("0.0.0.0", 4444, 1.0)

    def test_communication_errors_are_reported_without_a_traceback(self):
        args = Namespace(
            command="connect", host="127.0.0.1", port=80, timeout=1.0,
            connect_timeout=None, receive_timeout=None,
            source_address=None, source_port=None,
        )
        errors = StringIO()
        with (
            patch("main.parse_args", return_value=args),
            patch("CLI.commands.communication.connect_tcp", side_effect=communication_cmd.NetworkError("connection failed")),
            redirect_stderr(errors),
        ):
            status = main.main()

        self.assertEqual(status, 1)
        self.assertIn("network error: connection failed", errors.getvalue())
        self.assertNotIn("Traceback", errors.getvalue())

    def test_communication_ctrl_c_returns_130_without_traceback(self):
        args = Namespace(
            command="connect", host="127.0.0.1", port=80, timeout=1.0,
            connect_timeout=None, receive_timeout=None,
            source_address=None, source_port=None,
        )
        errors = StringIO()
        with (
            patch("main.parse_args", return_value=args),
            patch("CLI.commands.communication.connect_tcp", side_effect=KeyboardInterrupt),
            redirect_stderr(errors),
        ):
            status = main.main()

        self.assertEqual(status, 130)
        self.assertIn("communication interrupted", errors.getvalue())
        self.assertNotIn("Traceback", errors.getvalue())

    @patch("CLI.commands.scan.scan_port")
    @patch("CLI.commands.scan.resolve_ipv4", return_value=("203.0.113.10", "203.0.113.11"))
    @patch(
        "main.parse_args",
        return_value=Namespace(
            target="example.com", port=443, timeout=1.0, mode="tcp",
            profile="default", update_knowledge=False, verbose=False,
        ),
    )
    def test_scans_each_address_and_keeps_original_target(
        self, _parse_args, _resolve, scan_port
    ):
        scan_port.side_effect = lambda host, port, _timeout: ScanResult(
            host, port, "tcp", "open"
        )
        output = StringIO()
        with redirect_stdout(output):
            status = main.main()

        self.assertEqual(status, 0)
        self.assertEqual(
            scan_port.call_args_list,
            [call("203.0.113.10", 443, 1.0), call("203.0.113.11", 443, 1.0)],
        )
        self.assertIn("target: example.com", output.getvalue())

    @patch("CLI.commands.knowledge.fetch_iana_ports")
    @patch("CLI.commands.scan.scan_port")
    @patch("CLI.commands.scan.resolve_ipv4", return_value=("192.0.2.1",))
    @patch(
        "main.parse_args",
        return_value=Namespace(
            target="example.com", port=None, timeout=1.0, mode="tcp",
            profile="web", update_knowledge=False, verbose=False,
        ),
    )
    def test_profile_scan_reads_local_database_without_calling_api(
        self, _parse_args, _resolve, scan_port, fetch_iana_ports
    ):
        with tempfile.TemporaryDirectory() as temp_directory:
            database_path = os.path.join(temp_directory, "knowledge.sqlite3")
            scan_port.side_effect = lambda host, port, _timeout: ScanResult(
                host, port, "tcp", "open"
            )
            output = StringIO()
            with patch.dict(os.environ, {"NETWORK_SCANNER_DB_PATH": database_path}):
                with redirect_stdout(output):
                    status = main.main()

        self.assertEqual(status, 0)
        scanned_ports = [call.args[1] for call in scan_port.call_args_list]
        self.assertCountEqual(scanned_ports, [80, 443, 8080, 8443])
        self.assertEqual(len(scanned_ports), 4)
        fetch_iana_ports.assert_not_called()

    @patch(
        "CLI.commands.knowledge.fetch_iana_ports",
        return_value=(PortEntry(8443, "tcp", "https-alt", "HTTPS alternate"),),
    )
    @patch(
        "main.parse_args",
        return_value=Namespace(
            target=None, port=None, timeout=1.0, mode="tcp", profile="default",
            update_knowledge=True, verbose=False,
        ),
    )
    def test_update_operation_stores_source_data_locally(
        self, _parse_args, fetch_iana_ports
    ):
        with tempfile.TemporaryDirectory() as temp_directory:
            database_path = os.path.join(temp_directory, "knowledge.sqlite3")
            output = StringIO()
            with patch.dict(os.environ, {"NETWORK_SCANNER_DB_PATH": database_path}):
                with redirect_stdout(output):
                    status = main.main()
                with KnowledgeDatabase(database_path) as database:
                    records = PortRepository(database).get_port_knowledge(8443, "tcp")

        self.assertEqual(status, 0)
        self.assertEqual(records, (PortEntry(8443, "tcp", "https-alt", "HTTPS alternate"),))
        fetch_iana_ports.assert_called_once_with()

    @patch("CLI.commands.scan.resolve_ipv4", side_effect=socket.gaierror("not found"))
    @patch(
        "main.parse_args",
        return_value=Namespace(
            target="missing.example", port=443, timeout=1.0, mode="tcp",
            profile="default", update_knowledge=False, verbose=False,
        ),
    )
    def test_dns_failure_returns_error_without_scanning(self, _parse_args, _resolve):
        error_output = StringIO()
        output = StringIO()
        with redirect_stderr(error_output), redirect_stdout(output), patch(
            "CLI.commands.scan.scan_port"
        ) as scan_port:
            status = main.main()

        self.assertEqual(status, 2)
        self.assertIn("NETWORK SCANNER", output.getvalue())
        self.assertIn("could not resolve missing.example", error_output.getvalue())
        scan_port.assert_not_called()

    @patch("CLI.commands.scan.scan_port", return_value=ScanResult("192.0.2.1", 443, "tcp", "open"))
    @patch("CLI.commands.scan.resolve_ipv4", return_value=("192.0.2.1",))
    @patch(
        "main.parse_args",
        return_value=Namespace(
            target="example.com", port=443, timeout=1.0, mode="tcp",
            profile="default", update_knowledge=False, verbose=False,
            os_fingerprint=True,
        ),
    )
    def test_os_request_reports_unknown_without_inventing_a_candidate(
        self, _parse_args, _resolve, _scan
    ):
        output = StringIO()
        with redirect_stdout(output):
            status = main.main()

        self.assertEqual(status, 0)
        self.assertIn("OS fingerprint (192.0.2.1): unknown", output.getvalue())
        # The collector reports observed evidence only and never invents a
        # candidate: no family, name or confidence for an unknown result.
        self.assertNotIn("family=", output.getvalue())
        self.assertNotIn("confidence=", output.getvalue())
        self.assertIn("TCP/443 connect attempted", output.getvalue())

    @patch(
        "CLI.commands.scan.scan_port",
        return_value=ScanResult(
            "192.0.2.1", 22, "tcp", "unknown", "connection timed out", reason="timeout"
        ),
    )
    @patch("CLI.commands.scan.resolve_ipv4", return_value=("192.0.2.1",))
    @patch(
        "main.parse_args",
        return_value=Namespace(
            target="192.0.2.1", port=22, timeout=1.0, mode="tcp",
            profile="default", update_knowledge=False, verbose=True,
        ),
    )
    def test_verbose_prints_reason_and_detail(self, _parse_args, _resolve, _scan):
        output = StringIO()
        with redirect_stdout(output):
            status = main.main()

        self.assertEqual(status, 0)
        self.assertIn("reason: timeout", output.getvalue())
        self.assertIn("detail: connection timed out", output.getvalue())

    def test_probe_jobs_limit_workers_and_pass_timeout(self):
        calls = []
        prepared = iter(
            (
                ScanResult("192.0.2.1", 80, "tcp", "open"),
                ScanResult("192.0.2.1", 443, "tcp", "closed"),
            )
        )

        class RecordingExecutor:
            max_workers = None

            def __init__(self, max_workers):
                RecordingExecutor.max_workers = max_workers

            def submit(self, run, item):
                result = Future()
                result.set_result(run(item))
                return result

            def shutdown(self, wait=True, cancel_futures=False):
                return None

        def probe(host, port, timeout):
            calls.append((host, port, timeout))
            return next(prepared)

        with patch("CLI.engine.ThreadPoolExecutor", RecordingExecutor):
            outcomes = list(
                run_probe_jobs(
                    probe,
                    (("192.0.2.1", 80), ("192.0.2.1", 443)),
                    timeout=2.5,
                    concurrency=12,
                )
            )

        self.assertEqual(RecordingExecutor.max_workers, 2)
        self.assertEqual(
            calls,
            [("192.0.2.1", 80, 2.5), ("192.0.2.1", 443, 2.5)],
        )
        self.assertEqual([outcome[1] for outcome in outcomes], [80, 443])
        self.assertTrue(all(isinstance(outcome[2], ScanResult) for outcome in outcomes))

    def test_probe_jobs_keep_submission_order_when_completion_order_differs(self):
        second_finished = threading.Event()

        def probe(host, port, _timeout):
            if port == 80:
                self.assertTrue(second_finished.wait(timeout=2))
            else:
                second_finished.set()
            return ScanResult(host, port, "tcp", "open")

        outcomes = list(
            run_probe_jobs(
                probe,
                (("192.0.2.1", 80), ("192.0.2.1", 443)),
                timeout=1.0,
                concurrency=2,
            )
        )

        self.assertEqual([outcome[1] for outcome in outcomes], [80, 443])
        self.assertTrue(all(isinstance(outcome[2], ScanResult) for outcome in outcomes))

    def test_probe_job_exception_isolated_and_later_results_are_kept(self):
        failed = Future()
        failed.set_exception(RuntimeError("unexpected probe failure"))
        succeeded = Future()
        succeeded.set_result(ScanResult("192.0.2.1", 443, "tcp", "open"))
        futures = iter((failed, succeeded))

        with patch("CLI.engine.ThreadPoolExecutor") as executor_type:
            executor = executor_type.return_value
            executor.submit.side_effect = lambda *_args: next(futures)
            outcomes = list(
                run_probe_jobs(
                    lambda *_args: None,
                    (("192.0.2.1", 22), ("192.0.2.1", 443)),
                    timeout=1.0,
                    concurrency=2,
                )
            )

        self.assertIsInstance(outcomes[0][2], RuntimeError)
        self.assertIsInstance(outcomes[1][2], ScanResult)

    @patch(
        "CLI.commands.scan.run_probe_jobs",
        return_value=iter(
            (
                ("192.0.2.1", 22, RuntimeError("worker failure")),
                ("192.0.2.1", 443, ScanResult("192.0.2.1", 443, "tcp", "open")),
            )
        ),
    )
    @patch("CLI.commands.scan.resolve_ipv4", return_value=("192.0.2.1",))
    @patch(
        "main.parse_args",
        return_value=Namespace(
            target="192.0.2.1", port=22, timeout=1.0, mode="tcp",
            profile="default", update_knowledge=False, verbose=False,
            concurrency=10,
        ),
    )
    def test_main_reports_worker_failure_and_continues_other_results(
        self, _parse_args, _resolve, _run_jobs
    ):
        output = StringIO()
        errors = StringIO()
        with redirect_stdout(output), redirect_stderr(errors):
            status = main.main()

        self.assertEqual(status, 1)
        self.assertIn("TCP/443: open", output.getvalue())
        self.assertIn("TCP/22 probe worker failed", errors.getvalue())

    def test_descriptor_exhaustion_has_actionable_error_without_traceback(self):
        args = Namespace(
            target="192.0.2.1", port=443, timeout=1.0, mode="tcp",
            profile="default", update_knowledge=False, verbose=False,
            concurrency=128,
        )
        for error_number in (errno.EMFILE, errno.ENFILE):
            for origin in ("worker", "submission"):
                with self.subTest(error_number=error_number, origin=origin):
                    errors = StringIO()
                    with (
                        patch("main.parse_args", return_value=args),
                        patch("CLI.commands.scan.resolve_ipv4", return_value=("192.0.2.1",)),
                        patch("CLI.commands.scan.run_probe_jobs") as run_jobs,
                        redirect_stdout(StringIO()),
                        redirect_stderr(errors),
                    ):
                        if origin == "worker":
                            run_jobs.side_effect = None
                            run_jobs.return_value = iter(
                                (
                                    (
                                        "192.0.2.1",
                                        443,
                                        OSError(error_number, os.strerror(error_number)),
                                    ),
                                )
                            )
                        else:
                            run_jobs.side_effect = OSError(
                                error_number, os.strerror(error_number)
                            )
                        status = main.main()

                    self.assertEqual(status, 1)
                    self.assertIn("too many open files", errors.getvalue())
                    self.assertIn("reduce --concurrency", errors.getvalue())
                    self.assertIn("ulimit -n", errors.getvalue())
                    self.assertNotIn("Traceback", errors.getvalue())

    def test_other_oserror_during_scan_is_not_silenced(self):
        args = Namespace(
            target="192.0.2.1", port=443, timeout=1.0, mode="tcp",
            profile="default", update_knowledge=False, verbose=False,
            concurrency=10,
        )
        with (
            patch("main.parse_args", return_value=args),
            patch("CLI.commands.scan.resolve_ipv4", return_value=("192.0.2.1",)),
            patch(
                "CLI.commands.scan.run_probe_jobs",
                side_effect=OSError(errno.EACCES, os.strerror(errno.EACCES)),
            ),
            redirect_stdout(StringIO()),
            redirect_stderr(StringIO()),
        ):
            with self.assertRaises(OSError) as raised:
                main.main()

        self.assertEqual(raised.exception.errno, errno.EACCES)

    def test_probe_jobs_yields_descriptor_exhaustion_from_real_worker(self):
        def probe(host, port, _timeout):
            raise OSError(errno.EMFILE, os.strerror(errno.EMFILE))

        outcomes = list(
            run_probe_jobs(
                probe,
                (("192.0.2.1", 22), ("192.0.2.1", 23)),
                timeout=1.0,
                concurrency=2,
            )
        )

        self.assertEqual([outcome[1] for outcome in outcomes], [22, 23])
        for _host, _port, outcome in outcomes:
            self.assertIsInstance(outcome, OSError)
            self.assertEqual(outcome.errno, errno.EMFILE)

    def test_probe_jobs_lets_submission_descriptor_exhaustion_propagate(self):
        class ExhaustedExecutor:
            def submit(self, *_arguments):
                raise OSError(errno.EMFILE, os.strerror(errno.EMFILE))

            def shutdown(self, wait=True, cancel_futures=False):
                return None

        with patch("CLI.engine.ThreadPoolExecutor", return_value=ExhaustedExecutor()):
            with self.assertRaises(OSError) as raised:
                list(
                    run_probe_jobs(
                        lambda *_args: None,
                        (("192.0.2.1", 22),),
                        timeout=1.0,
                        concurrency=1,
                    )
                )

        self.assertEqual(raised.exception.errno, errno.EMFILE)

    def test_main_surfaces_worker_descriptor_exhaustion_from_real_probe(self):
        args = Namespace(
            target="192.0.2.1", port=443, timeout=1.0, mode="tcp",
            profile="default", update_knowledge=False, verbose=False,
            concurrency=4,
        )
        errors = StringIO()
        with (
            patch("main.parse_args", return_value=args),
            patch("CLI.commands.scan.resolve_ipv4", return_value=("192.0.2.1",)),
            patch(
                "CLI.commands.scan.scan_port",
                side_effect=OSError(errno.EMFILE, os.strerror(errno.EMFILE)),
            ),
            redirect_stdout(StringIO()),
            redirect_stderr(errors),
        ):
            status = main.main()

        self.assertEqual(status, 1)
        self.assertIn("too many open files", errors.getvalue())
        self.assertIn("reduce --concurrency", errors.getvalue())
        self.assertIn("ulimit -n", errors.getvalue())
        self.assertNotIn("Traceback", errors.getvalue())

    def test_main_surfaces_submission_descriptor_exhaustion_from_generator(self):
        args = Namespace(
            target="192.0.2.1", port=443, timeout=1.0, mode="tcp",
            profile="default", update_knowledge=False, verbose=False,
            concurrency=4,
        )
        errors = StringIO()
        with (
            patch("main.parse_args", return_value=args),
            patch("CLI.commands.scan.resolve_ipv4", return_value=("192.0.2.1",)),
            patch("CLI.engine.ThreadPoolExecutor") as executor_type,
            redirect_stdout(StringIO()),
            redirect_stderr(errors),
        ):
            executor = executor_type.return_value
            executor.submit.side_effect = OSError(
                errno.ENFILE, os.strerror(errno.ENFILE)
            )
            status = main.main()

        self.assertEqual(status, 1)
        self.assertIn("too many open files", errors.getvalue())
        self.assertIn("reduce --concurrency", errors.getvalue())
        self.assertIn("ulimit -n", errors.getvalue())
        self.assertNotIn("Traceback", errors.getvalue())

    def test_descriptor_exhaustion_surfaces_actionable_error_under_real_fd_limit(self):
        """Reproduce EMFILE for real (low RLIMIT_NOFILE, no mock).

        The cycle-1 fix handled EMFILE only in main(), but the probes converted
        every OSError into ScanResult(reason="socket_error"), so the handler was
        unreachable in real scans and exhaustion was reported as unknown ports
        with exit 0. With the probes re-raising EMFILE/ENFILE, a real scan under
        a low file-descriptor limit must exit non-zero with actionable guidance.
        """
        project_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        low_limit = 10
        with tempfile.TemporaryDirectory() as workdir:
            database_path = os.path.join(workdir, "knowledge.sqlite3")
            with patch.dict(
                os.environ, {"NETWORK_SCANNER_DB_PATH": database_path}
            ):
                with KnowledgeDatabase():
                    pass  # seed profiles once, at the normal fd limit
            for mode in ("tcp", "udp"):
                with self.subTest(mode=mode):
                    # 192.0.2.1 (TEST-NET-1) is a discard destination: probes
                    # hold their sockets until timeout, so exhaustion with
                    # eight concurrent workers is deterministic. No real host
                    # is contacted.
                    process = subprocess.Popen(
                        [
                            sys.executable, "main.py", "192.0.2.1",
                            "--mode", mode, "--concurrency", "8",
                            "--timeout", "1",
                        ],
                        cwd=project_root,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                        env=dict(os.environ, NETWORK_SCANNER_DB_PATH=database_path),
                        preexec_fn=lambda: resource.setrlimit(
                            resource.RLIMIT_NOFILE, (low_limit, low_limit)
                        ),
                    )
                    try:
                        stdout, stderr = process.communicate(timeout=60)
                    finally:
                        if process.poll() is None:
                            process.kill()
                            process.communicate()

                    self.assertEqual(process.returncode, 1)
                    self.assertIn("too many open files", stderr)
                    self.assertIn("reduce --concurrency", stderr)
                    self.assertIn("ulimit -n", stderr)
                    self.assertNotIn("Traceback", stderr)
                    self.assertNotIn("socket_error", stdout)

    def test_sigint_exits_promptly_with_slow_probe(self):
        child_code = (
            "import sys, time\n"
            "from unittest.mock import patch\n"
            "import main\n"
            "def slow_probe(*_args):\n"
            "    print('probe-started', file=sys.stderr, flush=True)\n"
            "    time.sleep(30)\n"
            "with patch('CLI.commands.scan.scan_port', new=slow_probe):\n"
            "    sys.argv = ['main.py', '127.0.0.1', '-p', '443', "
            "'--timeout', '30', '--concurrency', '1']\n"
            "    raise SystemExit(main.main())\n"
        )
        project_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        process = subprocess.Popen(
            [sys.executable, "-c", child_code],
            cwd=project_root,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            ready, _, _ = select.select([process.stderr], [], [], 5.0)
            self.assertTrue(ready, "timed out waiting for the mocked probe to start")
            marker = process.stderr.readline()
            self.assertIn("probe-started", marker)

            interrupted_at = time.monotonic()
            process.send_signal(signal.SIGINT)
            _stdout, remaining_stderr = process.communicate(timeout=5.0)
            elapsed = time.monotonic() - interrupted_at
        finally:
            if process.poll() is None:
                process.kill()
                process.communicate()

        errors = marker + remaining_stderr
        self.assertEqual(process.returncode, 130)
        self.assertIn("scan interrupted", errors)
        self.assertNotIn("Traceback", errors)
        self.assertLess(elapsed, 5.0, f"SIGINT shutdown took {elapsed:.3f}s")
        print(f"SIGINT shutdown measured in {elapsed:.3f}s", file=sys.stderr)

    @patch("CLI.commands.scan.resolve_ipv4", return_value=("192.0.2.1",))
    @patch("CLI.commands.scan.run_probe_jobs", side_effect=KeyboardInterrupt)
    @patch(
        "main.parse_args",
        return_value=Namespace(
            target="192.0.2.1", port=443, timeout=1.0, mode="tcp",
            profile="default", update_knowledge=False, verbose=False,
            concurrency=10,
        ),
    )
    def test_scan_ctrl_c_exits_130_without_traceback(
        self, _parse_args, _run_jobs, _resolve
    ):
        errors = StringIO()
        output = StringIO()
        with (
            patch("os._exit", side_effect=SystemExit(130)) as exit_process,
            redirect_stdout(output),
            redirect_stderr(errors),
            self.assertRaises(SystemExit) as raised,
        ):
            main.main()

        self.assertEqual(raised.exception.code, 130)
        exit_process.assert_called_once_with(130)
        self.assertIn("scan interrupted", errors.getvalue())
        self.assertNotIn("Traceback", errors.getvalue())

    @patch("CLI.commands.scan.resolve_ipv4", return_value=("192.0.2.1",))
    @patch(
        "main.parse_args",
        return_value=Namespace(
            target="192.0.2.1", port=None, timeout=1.0, mode="tcp",
            profile="nonexistent", update_knowledge=False, verbose=False,
            concurrency=10,
        ),
    )
    def test_unknown_profile_prints_error_and_returns_2(
        self, _parse_args, _resolve
    ):
        errors = StringIO()
        output = StringIO()
        with redirect_stdout(output), redirect_stderr(errors):
            status = main.main()

        self.assertEqual(status, 2)
        self.assertIn("error: unknown profile 'nonexistent'", errors.getvalue())

    @patch("CLI.commands.scan.resolve_ipv4", return_value=("192.0.2.1",))
    @patch(
        "main.parse_args",
        return_value=Namespace(
            target="192.0.2.1", port=None, timeout=1.0, mode="udp",
            profile="database", update_knowledge=False, verbose=False,
            concurrency=10,
        ),
    )
    def test_profile_with_no_ports_prints_error_and_returns_2(
        self, _parse_args, _resolve
    ):
        errors = StringIO()
        output = StringIO()
        with redirect_stdout(output), redirect_stderr(errors):
            status = main.main()

        self.assertEqual(status, 2)
        self.assertIn("error: profile 'database' has no ports for udp", errors.getvalue())

    @patch(
        "CLI.commands.knowledge.fetch_iana_ports",
        side_effect=knowledge_cmd.KnowledgeSourceError("download failed"),
    )
    @patch(
        "main.parse_args",
        return_value=Namespace(
            target=None, port=None, timeout=1.0, mode="tcp",
            profile="default", update_knowledge=True, verbose=False,
        ),
    )
    def test_update_knowledge_failure_prints_error_and_returns_2(
        self, _parse_args, _fetch
    ):
        errors = StringIO()
        output = StringIO()
        with redirect_stdout(output), redirect_stderr(errors):
            status = main.main()

        self.assertEqual(status, 2)
        self.assertIn("error: could not update local port knowledge: download failed", errors.getvalue())

    def test_probe_jobs_handles_none_or_negative_concurrency_safely(self):
        f = Future()
        f.set_result(ScanResult("192.0.2.1", 80, "tcp", "open"))
        with patch("CLI.engine.ThreadPoolExecutor") as executor_type:
            executor = executor_type.return_value
            executor.submit.return_value = f
            for invalid_concurrency in (None, 0, -5):
                outcomes = list(
                    run_probe_jobs(
                        lambda *_args: None,
                        (("192.0.2.1", 80),),
                        timeout=1.0,
                        concurrency=invalid_concurrency,  # type: ignore[arg-type]
                    )
                )
                self.assertEqual(len(outcomes), 1)


if __name__ == "__main__":
    unittest.main()
