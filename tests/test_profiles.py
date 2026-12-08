"""Tests for local profile administration and port-record lookup."""

import os
import sqlite3
import sys
import tempfile
import unittest
from argparse import Namespace
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

import main
from CLI.commands import profiles as profiles_cmd
from CLI.parser import parse_args
from knowledge.database import KnowledgeDatabase, builtin_profile_names
from knowledge.models import PortEntry
from knowledge.repository import (
    BuiltinProfileError,
    PortRepository,
    ProfileNotFoundError,
)


class ProfileParserTests(unittest.TestCase):
    def parse(self, *arguments: str):
        with patch.object(sys, "argv", ["main.py", *arguments]):
            with redirect_stderr(StringIO()):
                return parse_args()

    def test_profiles_actions_are_parsed(self):
        self.assertEqual(self.parse("profiles", "list").profile_action, "list")
        self.assertEqual(self.parse("profiles", "show", "web").name, "web")
        self.assertEqual(self.parse("profiles", "create", "lab").name, "lab")
        self.assertEqual(self.parse("profiles", "delete", "lab").name, "lab")

        add = self.parse("profiles", "add", "web", "tcp", "9443")
        self.assertEqual((add.name, add.protocol, add.port), ("web", "tcp", 9443))

        remove = self.parse("profiles", "remove", "web", "udp", "443")
        self.assertEqual(
            (remove.name, remove.protocol, remove.port), ("web", "udp", 443)
        )

    def test_profiles_reject_invalid_names(self):
        for name in ("", "-web", "web-", "a b", "web/1", "a" * 65):
            with self.subTest(name=name), self.assertRaises(SystemExit):
                self.parse("profiles", "show", name)

    def test_profiles_reject_invalid_protocol_and_port(self):
        for arguments in (
            ("profiles", "add", "web", "sctp", "80"),
            ("profiles", "add", "web", "tcp", "0"),
            ("profiles", "add", "web", "tcp", "65536"),
            ("profiles", "remove", "web", "icmp", "80"),
        ):
            with self.subTest(arguments=arguments), self.assertRaises(SystemExit):
                self.parse(*arguments)

    def test_knowledge_lookup_is_parsed(self):
        args = self.parse("knowledge", "lookup", "443", "tcp")
        self.assertEqual(args.command, "knowledge")
        self.assertEqual(args.knowledge_action, "lookup")
        self.assertEqual((args.port, args.protocol), (443, "tcp"))


class BuiltinProfileTests(unittest.TestCase):
    def test_bundled_profiles_are_available(self):
        self.assertEqual(
            builtin_profile_names(), ("database", "default", "mail", "web")
        )


class ProfileRepositoryTests(unittest.TestCase):
    def setUp(self):
        self.database = KnowledgeDatabase(":memory:")
        self.repository = PortRepository(self.database)

    def tearDown(self):
        self.database.close()

    def test_create_and_delete_custom_profile(self):
        self.assertTrue(self.repository.create_profile("lab"))
        self.assertIn("lab", self.repository.get_profiles())
        self.assertFalse(self.repository.create_profile("lab"))
        self.assertTrue(self.repository.delete_profile("lab"))
        self.assertNotIn("lab", self.repository.get_profiles())
        self.assertFalse(self.repository.delete_profile("lab"))

    def test_add_and_remove_ports_is_idempotent_and_explicit(self):
        self.assertTrue(self.repository.create_profile("lab"))
        self.assertTrue(self.repository.add_profile_port("lab", "tcp", 9000))
        self.assertFalse(self.repository.add_profile_port("lab", "tcp", 9000))
        self.assertEqual(self.repository.get_ports("lab", "tcp"), (9000,))
        self.assertTrue(self.repository.remove_profile_port("lab", "tcp", 9000))
        self.assertFalse(self.repository.remove_profile_port("lab", "tcp", 9000))
        self.assertEqual(self.repository.get_ports("lab", "tcp"), ())

    def test_builtin_profiles_can_be_edited(self):
        self.assertTrue(self.repository.add_profile_port("web", "tcp", 9443))
        self.assertIn(9443, self.repository.get_ports("web", "tcp"))
        self.assertTrue(self.repository.remove_profile_port("web", "tcp", 443))
        self.assertNotIn(443, self.repository.get_ports("web", "tcp"))

    def test_missing_profile_is_reported(self):
        with self.assertRaises(ProfileNotFoundError):
            self.repository.add_profile_port("missing", "tcp", 80)
        with self.assertRaises(ProfileNotFoundError):
            self.repository.remove_profile_port("missing", "tcp", 80)

    def test_invalid_values_are_rejected(self):
        with self.assertRaises(ValueError):
            self.repository.create_profile("")
        with self.assertRaises(ValueError):
            self.repository.add_profile_port("web", "sctp", 80)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            self.repository.add_profile_port("web", "tcp", 0)
        with self.assertRaises(ValueError):
            self.repository.remove_profile_port("web", "tcp", 65536)

    def test_data_layer_rejects_unsafe_profile_names(self):
        for name in (
            "bad name", "web'", 'web"', "web;drop", "--web", "../web",
            "web/1", "x\x00drop", "a" * 65,
        ):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.repository.create_profile(name)

    def test_data_layer_refuses_to_delete_builtin_profiles(self):
        for name in ("default", "web", "database", "mail"):
            with self.subTest(name=name), self.assertRaises(BuiltinProfileError):
                self.repository.delete_profile(name)

    def test_deleting_a_profile_removes_its_port_associations(self):
        self.assertTrue(self.repository.create_profile("lab"))
        self.assertTrue(self.repository.add_profile_port("lab", "udp", 5353))
        self.assertTrue(self.repository.delete_profile("lab"))
        self.assertTrue(self.repository.create_profile("lab"))
        self.assertEqual(self.repository.get_ports("lab", "udp"), ())


class ProfilePersistenceTests(unittest.TestCase):
    def test_user_edits_survive_reopening_the_database(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "knowledge.sqlite3"
            with KnowledgeDatabase(path) as database:
                repository = PortRepository(database)
                self.assertTrue(repository.add_profile_port("web", "tcp", 9443))
                self.assertTrue(repository.remove_profile_port("web", "tcp", 443))
                self.assertTrue(repository.create_profile("lab"))
                self.assertTrue(repository.add_profile_port("lab", "udp", 5353))

            with KnowledgeDatabase(path) as database:
                repository = PortRepository(database)
                web_tcp = repository.get_ports("web", "tcp")
                self.assertIn(9443, web_tcp)
                self.assertNotIn(443, web_tcp)
                self.assertEqual(repository.get_ports("lab", "udp"), (5353,))

    def test_builtin_profiles_are_not_duplicated_when_reopened(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "knowledge.sqlite3"
            with KnowledgeDatabase(path):
                pass
            with KnowledgeDatabase(path) as database:
                repository = PortRepository(database)
                self.assertEqual(
                    repository.get_profiles(),
                    ("database", "default", "mail", "web"),
                )


class ProfileCommandTests(unittest.TestCase):
    def _run(self, args, db_path, prepare=None):
        args.verbose = False
        stdout, stderr = StringIO(), StringIO()
        if prepare is not None:
            with KnowledgeDatabase(db_path) as database:
                prepare(PortRepository(database))
        with (
            patch.object(main, "parse_args", return_value=args),
            patch.dict(
                os.environ, {"NETWORK_SCANNER_DB_PATH": str(db_path)}, clear=False
            ),
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            status = main.main()
        return status, stdout.getvalue(), stderr.getvalue()

    def _args(self, action, **values):
        defaults = {
            "command": "profiles",
            "profile_action": action,
            "name": None,
            "protocol": None,
            "port": None,
        }
        defaults.update(values)
        return Namespace(**defaults)

    def _database(self, directory):
        return Path(directory) / "knowledge.sqlite3"

    def test_list_shows_builtin_profiles_with_counts(self):
        with tempfile.TemporaryDirectory() as directory:
            status, stdout, _stderr = self._run(
                self._args("list"), self._database(directory)
            )

        self.assertEqual(status, 0)
        self.assertIn("web: 4 tcp, 1 udp", stdout)
        self.assertIn("database: 5 tcp, 0 udp", stdout)

    def test_show_prints_ports_per_protocol(self):
        with tempfile.TemporaryDirectory() as directory:
            status, stdout, _stderr = self._run(
                self._args("show", name="web"), self._database(directory)
            )

        self.assertEqual(status, 0)
        self.assertIn("profile: web", stdout)
        self.assertIn("tcp: 80, 443, 8080, 8443", stdout)
        self.assertIn("udp: 443", stdout)

    def test_create_add_remove_delete_round_trip(self):
        with tempfile.TemporaryDirectory() as directory:
            db_path = self._database(directory)
            status, stdout, _stderr = self._run(
                self._args("create", name="lab"), db_path
            )
            self.assertEqual(status, 0)
            self.assertIn("profile 'lab' created", stdout)

            status, stdout, _stderr = self._run(
                self._args("add", name="lab", protocol="tcp", port=9000), db_path
            )
            self.assertEqual(status, 0)
            self.assertIn("port 9000/tcp added to profile 'lab'", stdout)

            status, stdout, _stderr = self._run(
                self._args("show", name="lab"), db_path
            )
            self.assertIn("tcp: 9000", stdout)

            status, stdout, _stderr = self._run(
                self._args("remove", name="lab", protocol="tcp", port=9000),
                db_path,
            )
            self.assertEqual(status, 0)
            self.assertIn("port 9000/tcp removed from profile 'lab'", stdout)

            status, stdout, _stderr = self._run(
                self._args("delete", name="lab"), db_path
            )
            self.assertEqual(status, 0)
            self.assertIn("profile 'lab' deleted", stdout)

    def test_builtin_profile_cannot_be_deleted(self):
        with tempfile.TemporaryDirectory() as directory:
            status, _stdout, stderr = self._run(
                self._args("delete", name="web"), self._database(directory)
            )

        self.assertEqual(status, 2)
        self.assertIn("built-in profile 'web' cannot be deleted", stderr)

    def test_unknown_profile_is_a_configuration_error(self):
        with tempfile.TemporaryDirectory() as directory:
            for action, values in (
                ("show", {"name": "missing"}),
                ("add", {"name": "missing", "protocol": "tcp", "port": 80}),
                ("remove", {"name": "missing", "protocol": "tcp", "port": 80}),
                ("delete", {"name": "missing"}),
            ):
                with self.subTest(action=action):
                    status, _stdout, stderr = self._run(
                        self._args(action, **values), self._database(directory)
                    )
                    self.assertEqual(status, 2)
                    self.assertIn("unknown profile 'missing'", stderr)

    def test_duplicate_create_and_duplicate_port_are_operation_errors(self):
        with tempfile.TemporaryDirectory() as directory:
            db_path = self._database(directory)
            status, _stdout, stderr = self._run(
                self._args("create", name="web"), db_path
            )
            self.assertEqual(status, 1)
            self.assertIn("already exists", stderr)

            status, _stdout, stderr = self._run(
                self._args("add", name="web", protocol="tcp", port=80), db_path
            )
            self.assertEqual(status, 1)
            self.assertIn("already present", stderr)

            status, _stdout, stderr = self._run(
                self._args("remove", name="web", protocol="tcp", port=8081),
                db_path,
            )
            self.assertEqual(status, 1)
            self.assertIn("is not present", stderr)

    def test_knowledge_lookup_reports_local_records_and_absence(self):
        with tempfile.TemporaryDirectory() as directory:
            db_path = self._database(directory)

            def prepare(repository):
                repository.replace_iana_entries(
                    (PortEntry(443, "tcp", "https", "HTTP over TLS"),)
                )

            args = Namespace(
                command="knowledge", knowledge_action="lookup",
                port=443, protocol="tcp", verbose=False,
            )
            status, stdout, _stderr = self._run(args, db_path, prepare)
            self.assertEqual(status, 0)
            self.assertIn("443/tcp:", stdout)
            self.assertIn("https - HTTP over TLS", stdout)

            args.port = 8443
            status, stdout, _stderr = self._run(args, db_path)
            self.assertEqual(status, 0)
            self.assertIn("no local records for 8443/tcp", stdout)

    def test_knowledge_lookup_escapes_control_characters_from_records(self):
        with tempfile.TemporaryDirectory() as directory:
            db_path = self._database(directory)

            def prepare(repository):
                repository.replace_iana_entries(
                    (
                        PortEntry(
                            443, "tcp", "evil\x1b[31m", "line\nbreak\x07"
                        ),
                    )
                )

            args = Namespace(
                command="knowledge", knowledge_action="lookup",
                port=443, protocol="tcp", verbose=False,
            )
            status, stdout, _stderr = self._run(args, db_path, prepare)

        self.assertEqual(status, 0)
        self.assertIn("\\x1b", stdout)
        self.assertIn("\\x0a", stdout)
        self.assertIn("\\x07", stdout)
        self.assertNotIn("\x1b", stdout)
        self.assertNotIn("\x07", stdout)
        self.assertEqual(len(stdout.rstrip("\n").splitlines()), 2)

    def test_profiles_list_escapes_untrusted_profile_names(self):
        with tempfile.TemporaryDirectory() as directory:
            db_path = self._database(directory)

            def prepare(repository):
                with repository.database.connection:
                    repository.database.connection.execute(
                        "INSERT INTO profiles (name) VALUES (?)", ("bad\x1b[31m",)
                    )

            status, stdout, _stderr = self._run(
                self._args("list"), db_path, prepare
            )

        self.assertEqual(status, 0)
        self.assertIn("bad\\x1b[31m", stdout)
        self.assertNotIn("\x1b", stdout)

    def test_database_errors_are_reported_without_traceback(self):
        with tempfile.TemporaryDirectory() as directory:
            with (
                patch.object(main, "parse_args", return_value=self._args("list")),
                patch.object(
                    profiles_cmd, "KnowledgeDatabase", side_effect=sqlite3.Error("boom")
                ),
                redirect_stdout(StringIO()),
                redirect_stderr(StringIO()) as stderr,
            ):
                status = main.main()

        self.assertEqual(status, 2)
        self.assertIn("could not access local profile knowledge", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
