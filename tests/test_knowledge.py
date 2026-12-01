"""Offline tests for IANA parsing, SQLite persistence, and profile lookup."""

import os
from pathlib import Path
import sqlite3
import stat
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from knowledge.api import (
    IANA_CSV_URL,
    REQUEST_TIMEOUT_SECONDS,
    KnowledgeSourceError,
    fetch_iana_ports,
    parse_iana_csv,
)
from knowledge.database import KnowledgeDatabase
from knowledge.models import PortEntry
from knowledge.repository import PortRepository


class IanaCsvTests(unittest.TestCase):
    @patch("knowledge.api.urllib.request.urlopen")
    def test_fetch_uses_bounded_timeout_and_parses_registry(self, urlopen):
        body = (
            b"Service Name,Port Number,Transport Protocol,Description\n"
            b"https,443,tcp,HTTP over TLS\n"
        )
        response = MagicMock()
        response.__enter__.return_value = response
        response.headers = {"Content-Length": str(len(body))}
        response.read.return_value = body
        urlopen.return_value = response

        self.assertEqual(
            fetch_iana_ports(),
            (PortEntry(443, "tcp", "https", "HTTP over TLS"),),
        )
        request = urlopen.call_args.args[0]
        self.assertEqual(request.full_url, IANA_CSV_URL)
        self.assertEqual(urlopen.call_args.kwargs["timeout"], REQUEST_TIMEOUT_SECONDS)

    @patch("knowledge.api.urllib.request.urlopen")
    def test_fetch_rejects_incomplete_response(self, urlopen):
        response = MagicMock()
        response.__enter__.return_value = response
        response.headers = {"Content-Length": "20"}
        response.read.return_value = b"short"
        urlopen.return_value = response

        with self.assertRaises(KnowledgeSourceError):
            fetch_iana_ports()

    @patch("knowledge.api.urllib.request.urlopen")
    def test_fetch_rejects_oversized_response(self, urlopen):
        response = MagicMock()
        response.__enter__.return_value = response
        response.headers = {}
        # Returns 16MB + 2 bytes
        response.read.return_value = b"x" * (16 * 1024 * 1024 + 2)
        urlopen.return_value = response

        with self.assertRaises(KnowledgeSourceError) as raised:
            fetch_iana_ports()
        self.assertIn("exceeds the size limit", str(raised.exception))

    @patch("knowledge.api.urllib.request.urlopen")
    def test_fetch_rejects_invalid_content_length(self, urlopen):
        response = MagicMock()
        response.__enter__.return_value = response
        response.headers = {"Content-Length": "not_an_int"}
        response.read.return_value = b"body"
        urlopen.return_value = response

        with self.assertRaises(KnowledgeSourceError) as raised:
            fetch_iana_ports()
        self.assertIn("invalid Content-Length", str(raised.exception))

    @patch("knowledge.api.urllib.request.urlopen", side_effect=OSError("connection refused"))
    def test_fetch_translates_os_error(self, _urlopen):
        with self.assertRaises(KnowledgeSourceError) as raised:
            fetch_iana_ports()
        self.assertIn("could not download IANA registry", str(raised.exception))

    def test_parse_iana_csv_rejects_empty_body(self):
        with self.assertRaises(KnowledgeSourceError):
            parse_iana_csv(b"")

    def test_parse_iana_csv_rejects_malformed_row_with_extra_fields(self):
        body = (
            "Service Name,Port Number,Transport Protocol,Description\n"
            "ssh,22,tcp,Secure Shell,extra,fields\n"
        ).encode()
        with self.assertRaises(KnowledgeSourceError) as raised:
            parse_iana_csv(body)
        self.assertIn("malformed CSV row", str(raised.exception))

    def test_parses_tcp_udp_and_ignores_other_protocols_and_blank_services(self):
        body = (
            "Service Name,Port Number,Transport Protocol,Description\n"
            "ssh,22,tcp,Secure Shell\n"
            "domain,53,udp,Domain Name Server\n"
            "discard,9,sctp,Discard\n"
            ",0,tcp,Reserved\n"
            "future-service,,tcp,Name without an assigned port\n"
        ).encode()
        entries = parse_iana_csv(body)
        self.assertEqual(
            entries,
            (
                PortEntry(22, "tcp", "ssh", "Secure Shell"),
                PortEntry(53, "udp", "domain", "Domain Name Server"),
            ),
        )

    def test_rejects_missing_columns_and_invalid_named_port(self):
        with self.assertRaises(KnowledgeSourceError):
            parse_iana_csv(b"name,port,protocol\nssh,22,tcp\n")

        invalid_port = (
            "Service Name,Port Number,Transport Protocol,Description\n"
            "ssh,70000,tcp,Secure Shell\n"
        ).encode()
        with self.assertRaises(KnowledgeSourceError):
            parse_iana_csv(invalid_port)

    def test_rejects_conflicting_duplicate_entries(self):
        body = (
            "Service Name,Port Number,Transport Protocol,Description\n"
            "ssh,22,tcp,Secure Shell\n"
            "ssh,22,tcp,Different description\n"
        ).encode()
        with self.assertRaises(KnowledgeSourceError):
            parse_iana_csv(body)

    def test_expands_bounded_port_ranges(self):
        body = (
            "Service Name,Port Number,Transport Protocol,Description\n"
            "x11,6000-6002,tcp,X Window System\n"
        ).encode()
        self.assertEqual(
            parse_iana_csv(body),
            (
                PortEntry(6000, "tcp", "x11", "X Window System"),
                PortEntry(6001, "tcp", "x11", "X Window System"),
                PortEntry(6002, "tcp", "x11", "X Window System"),
            ),
        )

    def test_rejects_unbounded_port_ranges(self):
        body = (
            "Service Name,Port Number,Transport Protocol,Description\n"
            "large,1-65535,tcp,Too many ports\n"
        ).encode()
        with self.assertRaises(KnowledgeSourceError):
            parse_iana_csv(body)


class DatabasePathTests(unittest.TestCase):
    def test_environment_override_rejects_parent_components_without_creating_files(self):
        with tempfile.TemporaryDirectory() as temp_directory:
            root = Path(temp_directory)
            override = root / "new-directory" / ".." / "escaped.sqlite3"
            with patch.dict(os.environ, {"NETWORK_SCANNER_DB_PATH": str(override)}):
                with self.assertRaisesRegex(ValueError, r"\.\."):
                    KnowledgeDatabase()

            self.assertFalse((root / "escaped.sqlite3").exists())
            self.assertFalse((root / "new-directory").exists())

    def test_environment_override_accepts_absolute_and_relative_paths(self):
        with tempfile.TemporaryDirectory() as temp_directory:
            root = Path(temp_directory)
            absolute_path = root / "absolute" / "knowledge.sqlite3"
            with patch.dict(os.environ, {"NETWORK_SCANNER_DB_PATH": str(absolute_path)}):
                with KnowledgeDatabase():
                    pass
            self.assertTrue(absolute_path.is_file())

            previous_directory = os.getcwd()
            try:
                os.chdir(root)
                with patch.dict(
                    os.environ,
                    {"NETWORK_SCANNER_DB_PATH": "relative/knowledge.sqlite3"},
                ):
                    with KnowledgeDatabase():
                        pass
            finally:
                os.chdir(previous_directory)
            self.assertTrue((root / "relative" / "knowledge.sqlite3").is_file())

    def test_new_database_file_has_owner_only_permissions(self):
        with tempfile.TemporaryDirectory() as temp_directory:
            database_path = Path(temp_directory) / "knowledge.sqlite3"
            with patch.dict(
                os.environ, {"NETWORK_SCANNER_DB_PATH": str(database_path)}
            ):
                with KnowledgeDatabase():
                    pass

            mode = stat.S_IMODE(database_path.stat().st_mode)
            self.assertEqual(mode, 0o600)


class PortRepositoryTests(unittest.TestCase):
    def setUp(self):
        self.database = KnowledgeDatabase(":memory:")
        self.repository = PortRepository(self.database)

    def tearDown(self):
        self.database.close()

    def test_profiles_are_local_and_protocol_specific(self):
        self.assertEqual(
            self.repository.get_ports("web", "tcp"), (80, 443, 8080, 8443)
        )
        self.assertEqual(self.repository.get_ports("web", "udp"), (443,))

    def test_iana_entries_persist_and_can_be_queried(self):
        entries = (PortEntry(443, "tcp", "https", "HTTP over TLS"),)
        self.assertEqual(self.repository.replace_iana_entries(entries), 1)
        self.assertEqual(self.repository.get_port_knowledge(443, "tcp"), entries)

    def test_new_sync_replaces_old_iana_rows(self):
        self.repository.replace_iana_entries(
            (PortEntry(443, "tcp", "https", "HTTP over TLS"),)
        )
        self.repository.replace_iana_entries(
            (PortEntry(8443, "tcp", "https-alt", "HTTPS alternate"),)
        )
        self.assertEqual(self.repository.get_port_knowledge(443, "tcp"), ())
        self.assertEqual(
            self.repository.get_port_knowledge(8443, "tcp"),
            (PortEntry(8443, "tcp", "https-alt", "HTTPS alternate"),),
        )

    def test_failed_replacement_rolls_back_and_keeps_previous_data(self):
        original = PortEntry(443, "tcp", "https", "HTTP over TLS")
        self.repository.replace_iana_entries((original,))

        with self.assertRaises(sqlite3.IntegrityError):
            self.repository.replace_iana_entries(
                (PortEntry(0, "tcp", "invalid", "Invalid port"),)
            )

        self.assertEqual(self.repository.get_port_knowledge(443, "tcp"), (original,))

    def test_repository_rejects_unsupported_protocol(self):
        with self.assertRaises(ValueError):
            self.repository.get_ports("default", "sctp")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            self.repository.get_port_knowledge(80, "icmp")  # type: ignore[arg-type]

    def test_empty_update_is_rejected_without_deleting_existing_data(self):
        original = PortEntry(443, "tcp", "https", "HTTP over TLS")
        self.repository.replace_iana_entries((original,))
        with self.assertRaises(ValueError):
            self.repository.replace_iana_entries(())
        self.assertEqual(self.repository.get_port_knowledge(443, "tcp"), (original,))

    def test_repository_rejects_unsupported_protocol(self):
        with self.assertRaises(ValueError):
            self.repository.get_ports("default", "sctp")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            self.repository.get_port_knowledge(80, "icmp")  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
