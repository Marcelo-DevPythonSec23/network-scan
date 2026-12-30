"""Tests for structured output (JSON/CSV) and its CLI integration."""

import csv
import importlib
import json
import sys
import unittest
from argparse import Namespace
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from unittest.mock import patch

import main
from CLI.commands import scan as scan_cmd
from CLI.output import (
    HOST_FIELDS,
    HTTP_FIELDS,
    SCAN_FIELDS,
    SERVICE_FIELDS,
    _flatten,
    _safe_cell,
    host_row,
    http_row,
    render_rows,
    scan_row,
    service_row,
)
from CLI.parser import parse_args
from discovery.hosts import HostResult
from discovery.result import ScanResult
from fingerprint.http import HttpEvidence, HttpObservation, TlsObservation
from fingerprint.service import ServiceEvidence, ServiceIdentification


def _parse_args(*arguments: str) -> Namespace:
    with patch.object(sys, "argv", ["main.py", *arguments]):
        with redirect_stderr(StringIO()):
            return parse_args()


class FormatParserTests(unittest.TestCase):
    def test_format_defaults_to_text_for_observation_commands(self):
        cases = (
            ("127.0.0.1",),
            ("discover", "127.0.0.1"),
            ("services", "127.0.0.1"),
            ("http", "127.0.0.1"),
        )
        for arguments in cases:
            with self.subTest(arguments=arguments):
                self.assertEqual(_parse_args(*arguments).format, "text")

    def test_format_accepts_json_and_csv(self):
        for output_format in ("json", "csv"):
            with self.subTest(output_format=output_format):
                args = _parse_args("services", "127.0.0.1", "--format", output_format)
                self.assertEqual(args.format, output_format)

    def test_invalid_format_is_rejected(self):
        with self.assertRaises(SystemExit):
            _parse_args("127.0.0.1", "--format", "xml")

    def test_os_fingerprint_requires_text_output(self):
        with self.assertRaises(SystemExit):
            _parse_args("127.0.0.1", "--os-fingerprint", "--format", "json")
        args = _parse_args("127.0.0.1", "--os-fingerprint", "--format", "text")
        self.assertTrue(args.os_fingerprint)

    def test_update_knowledge_requires_text_output(self):
        with self.assertRaises(SystemExit):
            _parse_args("--update-knowledge", "--format", "csv")
        args = _parse_args("--update-knowledge", "--format", "text")
        self.assertTrue(args.update_knowledge)


class RowSerializationTests(unittest.TestCase):
    def test_scan_row_keeps_native_types(self):
        row = scan_row(
            ScanResult(
                "127.0.0.1", 22, "tcp", "open", None, "example.com", None
            )
        )
        self.assertEqual(list(row), list(SCAN_FIELDS))
        self.assertIsInstance(row["port"], int)
        self.assertIsNone(row["reason"])
        self.assertIsNone(row["detail"])
        self.assertEqual(row["target"], "example.com")

    def test_host_row_keeps_optional_port_as_null(self):
        row = host_row(HostResult("192.0.2.1", "unresponsive", None, "no signal"))
        self.assertEqual(list(row), list(HOST_FIELDS))
        self.assertIsNone(row["port"])
        self.assertEqual(row["state"], "unresponsive")

    def test_service_row_nests_evidence_and_limitations(self):
        row = service_row(
            ServiceIdentification(
                "127.0.0.1", 22, "tcp", "identified", "ssh", "high",
                evidence=(ServiceEvidence("banner", "observed: SSH-2.0-Test"),),
                limitations=("passive banner only",),
            )
        )
        self.assertEqual(list(row), list(SERVICE_FIELDS))
        self.assertEqual(
            row["evidence"],
            [{"method": "banner", "observation": "observed: SSH-2.0-Test"}],
        )
        self.assertEqual(row["limitations"], ["passive banner only"])
        self.assertEqual(row["confidence"], "high")

    def test_http_row_nests_headers_tls_and_evidence(self):
        row = http_row(
            HttpObservation(
                "127.0.0.1", 443, "https", "observed", 200, "OK",
                headers=(("Server", "lab"),),
                tls=TlsObservation("TLSv1.3", "TLS_AES_256_GCM_SHA384", "a" * 64),
                evidence=(HttpEvidence("response", "HTTP 200 OK"),),
                limitations=("certificate chain is not validated",),
            )
        )
        self.assertEqual(list(row), list(HTTP_FIELDS))
        self.assertEqual(row["headers"], [{"name": "Server", "value": "lab"}])
        self.assertEqual(row["tls"]["version"], "TLSv1.3")
        self.assertEqual(row["tls"]["certificate_sha256"], "a" * 64)
        self.assertEqual(row["status_code"], 200)

    def test_http_row_keeps_missing_tls_as_null(self):
        row = http_row(
            HttpObservation(
                "127.0.0.1", 80, "http", "error",
                evidence=(HttpEvidence("response", "no status line"),),
            )
        )
        self.assertIsNone(row["tls"])
        self.assertIsNone(row["status_code"])


class JsonRenderingTests(unittest.TestCase):
    def test_json_keeps_numbers_null_and_unicode(self):
        rows = [
            {"host": "127.0.0.1", "port": 80, "detail": None, "text": "ação"},
        ]
        rendered = render_rows(rows, ("host", "port", "detail", "text"), "json")
        parsed = json.loads(rendered)
        self.assertEqual(parsed, rows)
        self.assertIsInstance(parsed[0]["port"], int)
        self.assertIn("ação", rendered)

    def test_json_does_not_escape_formula_characters(self):
        rows = [{"detail": "=1+1", "target": "@host"}]
        parsed = json.loads(render_rows(rows, ("detail", "target"), "json"))
        self.assertEqual(parsed[0]["detail"], "=1+1")
        self.assertEqual(parsed[0]["target"], "@host")

    def test_empty_json_is_an_empty_array(self):
        self.assertEqual(
            json.loads(render_rows([], SCAN_FIELDS, "json")), []
        )


class CsvRenderingTests(unittest.TestCase):
    def test_csv_writes_header_and_rows(self):
        rows = [
            {"host": "127.0.0.1", "port": 80, "state": "open"},
            {"host": "127.0.0.1", "port": 443, "state": "closed"},
        ]
        rendered = render_rows(rows, ("host", "port", "state"), "csv")
        parsed = list(csv.DictReader(StringIO(rendered)))
        self.assertEqual(
            parsed,
            [
                {"host": "127.0.0.1", "port": "80", "state": "open"},
                {"host": "127.0.0.1", "port": "443", "state": "closed"},
            ],
        )

    def test_csv_flattens_nested_values(self):
        row = service_row(
            ServiceIdentification(
                "127.0.0.1", 22, "tcp", "identified", "ssh", "high",
                evidence=(ServiceEvidence("banner", "observed: SSH-2.0-Test"),),
                limitations=("passive banner only", "port is not proof"),
            )
        )
        rendered = render_rows([row], SERVICE_FIELDS, "csv")
        parsed = list(csv.DictReader(StringIO(rendered)))[0]
        self.assertEqual(
            parsed["evidence"], "banner: observed: SSH-2.0-Test"
        )
        self.assertEqual(
            parsed["limitations"], "passive banner only; port is not proof"
        )

    def test_csv_flattens_tls_and_headers(self):
        row = http_row(
            HttpObservation(
                "127.0.0.1", 443, "https", "observed", 200, "OK",
                headers=(("Server", "lab"), ("X-Test", "yes")),
                tls=TlsObservation("TLSv1.3", "cipher", "b" * 64),
                evidence=(HttpEvidence("response", "HTTP 200 OK"),),
            )
        )
        rendered = render_rows([row], HTTP_FIELDS, "csv")
        parsed = list(csv.DictReader(StringIO(rendered)))[0]
        self.assertEqual(parsed["headers"], "Server: lab; X-Test: yes")
        self.assertIn("version=TLSv1.3", parsed["tls"])
        self.assertIn("cipher=cipher", parsed["tls"])
        self.assertIn("certificate_sha256=" + "b" * 64, parsed["tls"])

    def test_csv_prefixes_formula_leading_cells(self):
        for value in ("=cmd()", "+1", "-1", "@SUM(A1)", "\t=1", "\r=1"):
            with self.subTest(value=value):
                self.assertEqual(_safe_cell(value), "'" + value)

    def test_csv_formula_prefix_applies_after_nesting_starts_the_cell(self):
        row = {"host": "127.0.0.1", "limitations": ["=HYPERLINK(\"http://x\")"]}
        rendered = render_rows([row], ("host", "limitations"), "csv")
        parsed = list(csv.DictReader(StringIO(rendered)))[0]
        self.assertEqual(parsed["limitations"], "'=HYPERLINK(\"http://x\")")

    def test_csv_nested_value_not_at_cell_start_is_not_a_formula(self):
        row = {
            "host": "127.0.0.1",
            "headers": [{"name": "X-Evil", "value": "=HYPERLINK(\"http://x\")"}],
        }
        rendered = render_rows([row], ("host", "headers"), "csv")
        parsed = list(csv.DictReader(StringIO(rendered)))[0]
        self.assertEqual(parsed["headers"], "X-Evil: =HYPERLINK(\"http://x\")")

    def test_csv_does_not_prefix_ordinary_cells(self):
        for value in ("open", "22", "0.0.0.0", ""):
            with self.subTest(value=value):
                self.assertEqual(_safe_cell(value), value)

    def test_empty_csv_is_header_only(self):
        rendered = render_rows([], ("host", "port"), "csv")
        self.assertEqual(rendered, "host,port")

    def test_unsupported_format_raises(self):
        with self.assertRaises(ValueError):
            render_rows([], SCAN_FIELDS, "text")

    def test_flatten_handles_unknown_and_missing_values(self):
        self.assertEqual(_flatten(None), "")
        self.assertEqual(_flatten(22), "22")
        self.assertEqual(_flatten({"a": 1, "b": None}), "a=1")


# Handlers vivem em CLI/commands/<comando>.py desde EVO-015 Etapa I; os
# patches devem alcancar o modulo que realmente executa o fluxo.
_COMMAND_MODULES = {
    "discover": "CLI.commands.discovery",
    "services": "CLI.commands.services",
    "http": "CLI.commands.http",
    "topology": "CLI.commands.topology",
    "security": "CLI.commands.security",
    "plugins": "CLI.commands.plugins",
    "traffic": "CLI.commands.traffic",
    "vuln": "CLI.commands.vulnerability",
    "cve": "CLI.commands.vulnerability",
    "report": "CLI.commands.reports",
}


class _MainFlow:
    def _run(self, args, **patches):
        stdout, stderr = StringIO(), StringIO()
        command = getattr(args, "command", None)
        # ``scan`` e o comando padrao (sem ``command``); seu handler vive em
        # CLI.commands.scan desde a EVO-015 Etapa I.
        module_name = _COMMAND_MODULES.get(command, "CLI.commands.scan")
        handler_module = None
        if module_name:
            try:
                handler_module = importlib.import_module(module_name)
            except ModuleNotFoundError:
                # Comando ainda nao migrado para CLI/commands (foco incremental).
                handler_module = None
        with (
            patch.object(main, "parse_args", return_value=args),
            patch.object(main, "show_banner"),
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            for target, value in patches.items():
                # Patch no modulo do handler quando o simbolo existe la;
                # caso contrario, no main (compatibilidade com comandos ainda
                # nao migrados). Nomes legados do main (``_run_host_jobs``)
                # sao mapeados para o nome publico do handler
                # (``run_host_jobs``) apos a extracao da EVO-015 Etapa I.
                patched = False
                if handler_module is not None:
                    handler_target = target
                    if not hasattr(handler_module, handler_target) and target.startswith("_"):
                        handler_target = target.lstrip("_")
                    if hasattr(handler_module, handler_target):
                        patcher = patch.object(handler_module, handler_target, **value)
                        patched = True
                if not patched:
                    patcher = patch.object(main, target, **value)
                patcher.start()
                self.addCleanup(patcher.stop)
                if patched:
                    # Tambem cobre a referencia importada pelo main, quando
                    # existir, para que o dispatch observe o mock.
                    if hasattr(main, target):
                        patcher = patch.object(main, target, **value)
                        patcher.start()
                        self.addCleanup(patcher.stop)
            status = main.main()
        return status, stdout.getvalue(), stderr.getvalue()


class ScanFormatFlowTests(_MainFlow, unittest.TestCase):
    def _args(self, **values):
        defaults = {
            "command": None,
            "target": "example.com",
            "port": 9,
            "timeout": 1.0,
            "concurrency": 10,
            "mode": "tcp",
            "profile": "default",
            "update_knowledge": False,
            "os_fingerprint": False,
            "verbose": False,
            "format": "json",
        }
        defaults.update(values)
        return Namespace(**defaults)

    def _outcomes(self):
        return (
            ("127.0.0.1", 9, ScanResult("127.0.0.1", 9, "tcp", "closed")),
            (
                "127.0.0.1",
                22,
                ScanResult(
                    "127.0.0.1", 22, "tcp", "open", "socket accepted", "example.com"
                ),
            ),
        )

    def test_scan_json_writes_only_documents_to_stdout(self):
        status, stdout, stderr = self._run(
            self._args(),
            resolve_ipv4={"return_value": ("127.0.0.1",)},
            _run_probe_jobs={"return_value": iter(self._outcomes())},
        )
        self.assertEqual(status, 0)
        parsed = json.loads(stdout)
        self.assertEqual([row["port"] for row in parsed], [9, 22])
        self.assertEqual(parsed[1]["target"], "example.com")
        self.assertIsNone(parsed[0]["reason"])
        self.assertNotIn("TCP/", stdout)
        self.assertEqual(stderr, "")

    def test_scan_json_keeps_banner_off_stdout(self):
        stdout, stderr = StringIO(), StringIO()
        with (
            patch.object(main, "parse_args", return_value=self._args()),
            patch.object(scan_cmd, "resolve_ipv4", return_value=("127.0.0.1",)),
            patch.object(
                scan_cmd, "run_probe_jobs",
                return_value=iter(self._outcomes()),
            ),
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            status = main.main()
        self.assertEqual(status, 0)
        self.assertEqual(json.loads(stdout.getvalue())[0]["port"], 9)
        self.assertIn("NETWORK SCANNER", stderr.getvalue())

    def test_scan_csv_writes_header_and_rows(self):
        status, stdout, _stderr = self._run(
            self._args(format="csv"),
            resolve_ipv4={"return_value": ("127.0.0.1",)},
            _run_probe_jobs={"return_value": iter(self._outcomes())},
        )
        self.assertEqual(status, 0)
        parsed = list(csv.DictReader(StringIO(stdout)))
        self.assertEqual(len(parsed), 2)
        self.assertEqual(parsed[1]["port"], "22")
        self.assertEqual(parsed[1]["target"], "example.com")


class DiscoverFormatFlowTests(_MainFlow, unittest.TestCase):
    def _args(self, **values):
        defaults = {
            "command": "discover",
            "target": "192.0.2.0/30",
            "ports": (80,),
            "timeout": 1.0,
            "concurrency": 10,
            "verbose": False,
            "format": "json",
        }
        defaults.update(values)
        return Namespace(**defaults)

    def test_discover_json_includes_up_and_unresponsive_hosts(self):
        outcomes = (
            ("192.0.2.1", HostResult("192.0.2.1", "up", 80, "TCP/80 open")),
            ("192.0.2.2", HostResult("192.0.2.2", "unresponsive", None, "no signal")),
        )
        status, stdout, stderr = self._run(
            self._args(),
            expand_target={"return_value": ("192.0.2.1", "192.0.2.2")},
            _run_host_jobs={"return_value": iter(outcomes)},
        )
        self.assertEqual(status, 0)
        parsed = json.loads(stdout)
        self.assertEqual([row["state"] for row in parsed], ["up", "unresponsive"])
        self.assertIsNone(parsed[1]["port"])
        self.assertIn("1 host(s) up out of 2 scanned", stderr)


class ServicesFormatFlowTests(_MainFlow, unittest.TestCase):
    def _args(self, **values):
        defaults = {
            "command": "services",
            "target": "127.0.0.1",
            "ports": (22, 80),
            "timeout": 1.0,
            "concurrency": 10,
            "verbose": False,
            "format": "json",
        }
        defaults.update(values)
        return Namespace(**defaults)

    def test_services_json_reports_evidence_and_confidence(self):
        results = {
            22: ServiceIdentification(
                "127.0.0.1", 22, "tcp", "identified", "ssh", "high",
                evidence=(ServiceEvidence("banner", "observed: SSH-2.0-Test"),),
            ),
            80: ServiceIdentification(
                "127.0.0.1", 80, "tcp", "unidentified",
                evidence=(ServiceEvidence("banner", "no banner within 1s"),),
            ),
        }
        status, stdout, stderr = self._run(
            self._args(),
            resolve_ipv4={"return_value": ("127.0.0.1",)},
            identify_service={"side_effect": lambda host, port, timeout: results[port]},
        )
        self.assertEqual(status, 0)
        parsed = json.loads(stdout)
        self.assertEqual(parsed[0]["service"], "ssh")
        self.assertEqual(parsed[0]["confidence"], "high")
        self.assertIsNone(parsed[1]["service"])
        self.assertIsNone(parsed[1]["confidence"])
        self.assertIn("1 service(s) identified out of 2 probed", stderr)


class HttpFormatFlowTests(_MainFlow, unittest.TestCase):
    def _args(self, **values):
        defaults = {
            "command": "http",
            "target": "127.0.0.1",
            "scheme": "https",
            "ports": (443,),
            "path": "/",
            "timeout": 1.0,
            "concurrency": 10,
            "verbose": False,
            "format": "json",
        }
        defaults.update(values)
        return Namespace(**defaults)

    def test_http_json_reports_observed_head(self):
        result = HttpObservation(
            "127.0.0.1", 443, "https", "observed", 200, "OK",
            headers=(("Server", "lab"),),
            tls=TlsObservation("TLSv1.3", "TLS_AES_256_GCM_SHA384", "d" * 64),
            evidence=(HttpEvidence("response", "HTTP 200 OK"),),
        )
        status, stdout, stderr = self._run(
            self._args(),
            resolve_ipv4={"return_value": ("127.0.0.1",)},
            observe_http={"return_value": result},
        )
        self.assertEqual(status, 0)
        parsed = json.loads(stdout)
        self.assertEqual(parsed[0]["status_code"], 200)
        self.assertEqual(parsed[0]["headers"], [{"name": "Server", "value": "lab"}])
        self.assertEqual(parsed[0]["tls"]["version"], "TLSv1.3")
        self.assertIn("1 HTTP response(s) observed out of 1 probed", stderr)
        self.assertNotIn("HTTP/443", stdout)

    def test_http_csv_keeps_summary_on_stderr(self):
        result = HttpObservation(
            "127.0.0.1", 443, "https", "unreachable",
            evidence=(HttpEvidence("tcp_connect", "connection refused"),),
        )
        status, stdout, stderr = self._run(
            self._args(format="csv"),
            resolve_ipv4={"return_value": ("127.0.0.1",)},
            observe_http={"return_value": result},
        )
        self.assertEqual(status, 0)
        parsed = list(csv.DictReader(StringIO(stdout)))[0]
        self.assertEqual(parsed["state"], "unreachable")
        self.assertEqual(parsed["status_code"], "")
        self.assertIn("0 HTTP response(s) observed out of 1 probed", stderr)


if __name__ == "__main__":
    unittest.main()
