"""Tests for passive TCP operating-system fingerprinting."""

import errno
import socket
import unittest
from unittest.mock import MagicMock, patch

from fingerprint.OS import OSFingerprint
from fingerprint.os_fingerprint import assess_os, _classify_from_banner


class ClassifyBannerTests(unittest.TestCase):
    def test_windows_banner(self):
        family, name, confidence = _classify_from_banner(
            "Microsoft-HTTPAPI/2.0"
        )
        self.assertEqual((family, name), ("Windows", "Windows"))
        self.assertGreaterEqual(confidence, 0.5)

    def test_openssh_banner(self):
        family, name, confidence = _classify_from_banner("SSH-2.0-OpenSSH_8.9")
        self.assertEqual((family, name), ("Linux/Unix", "OpenSSH"))
        self.assertGreaterEqual(confidence, 0.5)

    def test_generic_ssh_banner(self):
        family, name, confidence = _classify_from_banner("SSH-2.0-libssh")
        self.assertEqual(family, "Linux/Unix")
        self.assertIsNone(name)
        self.assertGreater(confidence, 0.0)

    def test_http_banner_carries_no_os_hint(self):
        family, name, confidence = _classify_from_banner("HTTP/1.1 200 OK")
        self.assertIsNone(family)
        self.assertIsNone(name)
        self.assertEqual(confidence, 0.0)

    def test_empty_banner_carries_no_hint(self):
        self.assertEqual(_classify_from_banner(""), (None, None, 0.0))


class FakeSocket:
    """A socket-like object used to simulate connect/read behavior."""

    def __init__(self, banner: bytes = b"", *, close_after: bool = False):
        self.banner = banner
        self.close_after = close_after
        self.settimeout_called = False
        self.closed = False

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        self.closed = True

    def settimeout(self, value):
        self.settimeout_called = True

    def recv(self, size):
        if self.close_after:
            raise ConnectionResetError("peer reset")
        return self.banner


class AssessOSTests(unittest.TestCase):
    def test_open_port_with_windows_banner_is_probable(self):
        fake = FakeSocket(b"Microsoft-HTTPAPI/2.0\r\n")
        with patch(
            "fingerprint.os_fingerprint.socket.create_connection",
            return_value=fake,
        ):
            result = assess_os("192.0.2.1", 80, timeout=2.0)

        self.assertIsInstance(result, OSFingerprint)
        self.assertEqual(result.target, "192.0.2.1")
        self.assertEqual(result.status, "probable")
        self.assertEqual(result.family, "Windows")
        self.assertEqual(result.name, "Windows")
        self.assertGreaterEqual(result.confidence, 0.5)
        self.assertTrue(any("banner" in item.method for item in result.evidence))

    def test_open_port_with_openssh_banner_is_probable(self):
        fake = FakeSocket(b"SSH-2.0-OpenSSH_8.9\r\n")
        with patch(
            "fingerprint.os_fingerprint.socket.create_connection",
            return_value=fake,
        ):
            result = assess_os("192.0.2.1", 22, timeout=2.0)

        self.assertEqual(result.status, "probable")
        self.assertEqual(result.family, "Linux/Unix")
        self.assertEqual(result.name, "OpenSSH")

    def test_open_port_without_banner_is_unknown(self):
        fake = FakeSocket(b"")
        with patch(
            "fingerprint.os_fingerprint.socket.create_connection",
            return_value=fake,
        ):
            result = assess_os("192.0.2.1", 80, timeout=2.0)

        self.assertEqual(result.status, "unknown")
        self.assertIsNone(result.family)
        self.assertIsNone(result.name)
        self.assertIsNone(result.confidence)

    def test_open_port_with_http_banner_is_unknown(self):
        fake = FakeSocket(b"HTTP/1.1 200 OK\r\n")
        with patch(
            "fingerprint.os_fingerprint.socket.create_connection",
            return_value=fake,
        ):
            result = assess_os("192.0.2.1", 80, timeout=2.0)

        # HTTP runs on any OS: no OS hint, stays unknown.
        self.assertEqual(result.status, "unknown")
        self.assertTrue(
            any("banner" in item.method for item in result.evidence)
        )

    def test_connection_refused_is_unknown(self):
        with patch(
            "fingerprint.os_fingerprint.socket.create_connection",
            side_effect=ConnectionRefusedError(),
        ):
            result = assess_os("192.0.2.1", 80, timeout=2.0)

        self.assertEqual(result.status, "unknown")
        self.assertTrue(
            any("closed (RST)" in item.observation for item in result.evidence)
        )

    def test_connect_timeout_is_unknown(self):
        with patch(
            "fingerprint.os_fingerprint.socket.create_connection",
            side_effect=socket.timeout(),
        ):
            result = assess_os("192.0.2.1", 80, timeout=0.5)

        self.assertEqual(result.status, "unknown")
        self.assertTrue(
            any("timeout" in item.observation for item in result.evidence)
        )

    def test_banner_read_timeout_is_unknown(self):
        fake = FakeSocket(b"")
        fake.settimeout = MagicMock()
        with patch(
            "fingerprint.os_fingerprint.socket.create_connection",
            return_value=fake,
        ), patch.object(socket, "timeout", socket.timeout):
            # Make recv raise a timeout so the banner-read path is exercised.
            def _recv(size):
                raise socket.timeout()

            fake.recv = _recv
            result = assess_os("192.0.2.1", 80, timeout=2.0)

        self.assertEqual(result.status, "unknown")
        self.assertTrue(
            any("banner" in item.method for item in result.evidence)
        )

    def test_file_descriptor_exhaustion_is_reraised(self):
        for error_number in (errno.EMFILE, errno.ENFILE):
            with self.subTest(error_number=error_number):
                error = OSError(error_number, "too many open files")
                with patch(
                    "fingerprint.os_fingerprint.socket.create_connection",
                    side_effect=error,
                ):
                    with self.assertRaises(OSError) as raised:
                        assess_os("192.0.2.1", 80, timeout=1.0)
                self.assertEqual(raised.exception.errno, error_number)

    def test_invalid_target_is_rejected(self):
        with self.assertRaises(ValueError):
            assess_os("", 80)
        with self.assertRaises(ValueError):
            assess_os("   ", 80)

    def test_invalid_port_is_rejected(self):
        with self.assertRaises(ValueError):
            assess_os("192.0.2.1", 0)
        with self.assertRaises(ValueError):
            assess_os("192.0.2.1", 65536)

    def test_non_boolean_confidence_is_kept(self):
        fake = FakeSocket(b"SSH-2.0-OpenSSH_8.9\r\n")
        with patch(
            "fingerprint.os_fingerprint.socket.create_connection",
            return_value=fake,
        ):
            result = assess_os("192.0.2.1", 22, timeout=2.0)

        self.assertIsInstance(result.confidence, float)
        self.assertGreaterEqual(result.confidence, 0.0)
        self.assertLessEqual(result.confidence, 1.0)


if __name__ == "__main__":
    unittest.main()
