"""Dispatch tests for the thin ``main.main`` entry point (EVO-015 Etapa I).

The entry point must only initialize logging, print the banner and forward the
parsed command to the matching handler in ``CLI.commands``. These tests pin the
command -> handler map, the return codes and the banner stream so a future
refactor cannot silently reroute or drop a command.
"""

import unittest
from argparse import Namespace
from contextlib import redirect_stderr
from io import StringIO
from unittest.mock import patch

import main


# Attributes every handler may read from the namespace. ``parse_args`` is
# already covered by its own tests; here we only need a complete-shaped object.
_BASE_DEFAULTS = {
    "command": None,
    "target": "192.0.2.10",
    "scheme": "http",
    "format": "text",
    "verbose": False,
    "plugin_command": "list",
    "traffic_command": "stats",
    "report_command": "generate",
    "cve_command": "stats",
    "profile_action": "list",
    "update_knowledge": False,
}

_HANDLERS = (
    "run_discovery",
    "run_services",
    "run_http",
    "run_topology",
    "run_security",
    "run_plugins",
    "run_traffic",
    "run_vuln",
    "run_report",
    "run_cve",
    "run_profiles",
    "run_knowledge",
    "run_communication",
    "run_scan",
    "update_knowledge",
)


def _args(**values: object) -> Namespace:
    merged = dict(_BASE_DEFAULTS)
    merged.update(values)
    return Namespace(**merged)


class DispatchTests(unittest.TestCase):
    def _run(self, args: Namespace):
        """Run ``main.main`` with every handler replaced by a distinct sentinel."""

        sentinels = {name: object() for name in _HANDLERS}
        called: list[str] = []
        stderr_stream = StringIO()

        def make(name: str, sentinel: object):
            def handler(*_args, **_kwargs):
                called.append(name)
                return sentinel

            return handler

        with (
            patch.object(main, "parse_args", return_value=args),
            patch.object(main, "logging"),
            patch.object(main, "show_banner") as banner,
            redirect_stderr(stderr_stream),
        ):
            for name in _HANDLERS:
                patcher = patch.object(main, name, new=make(name, sentinels[name]))
                patcher.start()
                self.addCleanup(patcher.stop)
            result = main.main()
        return result, called, banner, sentinels, stderr_stream

    def test_each_named_command_routes_to_its_handler(self):
        cases = {
            "discover": "run_discovery",
            "services": "run_services",
            "http": "run_http",
            "topology": "run_topology",
            "security": "run_security",
            "plugins": "run_plugins",
            "traffic": "run_traffic",
            "vuln": "run_vuln",
            "report": "run_report",
            "cve": "run_cve",
            "profiles": "run_profiles",
            "knowledge": "run_knowledge",
        }
        for command, handler in cases.items():
            with self.subTest(command=command):
                result, called, _banner, sentinels, _stderr = self._run(_args(command=command))
                self.assertEqual(called, [handler])
                self.assertIs(result, sentinels[handler])

    def test_unknown_command_falls_back_to_communication(self):
        for command in ("connect", "listen", "udp-connect", "udp-listen"):
            with self.subTest(command=command):
                result, called, _banner, sentinels, _stderr = self._run(_args(command=command))
                self.assertEqual(called, ["run_communication"])
                self.assertIs(result, sentinels["run_communication"])

    def test_no_command_with_update_knowledge_updates_registry(self):
        result, called, _banner, sentinels, _stderr = self._run(_args(update_knowledge=True))
        self.assertEqual(called, ["update_knowledge"])
        self.assertIs(result, sentinels["update_knowledge"])

    def test_no_command_defaults_to_scan(self):
        result, called, _banner, sentinels, _stderr = self._run(_args(update_knowledge=False))
        self.assertEqual(called, ["run_scan"])
        self.assertIs(result, sentinels["run_scan"])

    def test_handler_return_code_is_preserved(self):
        # A non-zero code from the handler must reach the caller unchanged.
        code = 7
        with (
            patch.object(main, "parse_args", return_value=_args(command="services")),
            patch.object(main, "logging"),
            patch.object(main, "show_banner"),
            patch.object(main, "run_services", return_value=code) as handler,
            redirect_stderr(StringIO()),
        ):
            self.assertEqual(main.main(), code)
        handler.assert_called_once()

    def test_text_scan_banner_uses_stdout(self):
        _result, _called, banner, _sentinels, stderr_stream = self._run(_args(command=None))
        banner.assert_called_once()
        self.assertIsNone(banner.call_args.kwargs.get("stream"))

    def test_structured_output_sends_banner_to_stderr(self):
        _result, _called, banner, _sentinels, stderr_stream = self._run(
            _args(command="services", format="json")
        )
        banner.assert_called_once()
        self.assertIs(banner.call_args.kwargs.get("stream"), stderr_stream)

    def test_any_named_command_sends_banner_to_stderr(self):
        _result, _called, banner, _sentinels, stderr_stream = self._run(_args(command="discover"))
        banner.assert_called_once()
        self.assertIs(banner.call_args.kwargs.get("stream"), stderr_stream)


if __name__ == "__main__":
    unittest.main()
