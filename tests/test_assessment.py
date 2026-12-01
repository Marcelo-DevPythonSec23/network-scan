"""Tests for security assessment module."""

import unittest

from discovery.result import ScanResult
from fingerprint.service import ServiceIdentification
from fingerprint.service import ServiceEvidence
from fingerprint.http import HttpObservation
from fingerprint.http import HttpEvidence
from fingerprint.http import TlsObservation
from assessment.finding import Finding, FindingSeverity, FindingConfidence
from assessment.security import (
    check_unencrypted_protocol,
    check_service_on_non_standard_port,
    check_unidentified_open_port,
    check_https_without_validation,
    check_old_ssh_version,
    assess_security,
)


class CheckUnencryptedProtocolTests(unittest.TestCase):
    def test_flags_open_unencrypted_port(self):
        finding = check_unencrypted_protocol(
            target="192.0.2.1",
            port=23,
            protocol="tcp",
            state="open",
            service=None,
        )
        self.assertIsNotNone(finding)
        self.assertEqual(finding.check_id, "unencrypted-protocol")
        self.assertEqual(finding.severity, "medium")

    def test_does_not_flag_closed_port(self):
        finding = check_unencrypted_protocol(
            target="192.0.2.1",
            port=23,
            protocol="tcp",
            state="closed",
            service=None,
        )
        self.assertIsNone(finding)

    def test_does_not_flag_encrypted_port(self):
        finding = check_unencrypted_protocol(
            target="192.0.2.1",
            port=443,
            protocol="tcp",
            state="open",
            service=None,
        )
        self.assertIsNone(finding)

    def test_includes_service_name_in_evidence(self):
        finding = check_unencrypted_protocol(
            target="192.0.2.1",
            port=80,
            protocol="tcp",
            state="open",
            service="http",
        )
        self.assertIsNotNone(finding)
        self.assertIn("http", finding.evidence)


class CheckNonStandardPortTests(unittest.TestCase):
    def test_flags_ssh_on_non_standard_port(self):
        finding = check_service_on_non_standard_port(
            target="192.0.2.1",
            port=2222,
            protocol="tcp",
            service="ssh",
        )
        self.assertIsNotNone(finding)
        self.assertEqual(finding.check_id, "non-standard-port")
        self.assertEqual(finding.severity, "info")
        self.assertEqual(finding.confidence, "confirmed")

    def test_does_not_flag_ssh_on_standard_port(self):
        finding = check_service_on_non_standard_port(
            target="192.0.2.1",
            port=22,
            protocol="tcp",
            service="ssh",
        )
        self.assertIsNone(finding)

    def test_does_not_flag_unknown_service(self):
        finding = check_service_on_non_standard_port(
            target="192.0.2.1",
            port=9999,
            protocol="tcp",
            service=None,
        )
        self.assertIsNone(finding)


class CheckUnidentifiedOpenPortTests(unittest.TestCase):
    def test_flags_open_port_without_service(self):
        finding = check_unidentified_open_port(
            target="192.0.2.1",
            port=9999,
            protocol="tcp",
            state="open",
            service=None,
        )
        self.assertIsNotNone(finding)
        self.assertEqual(finding.check_id, "unidentified-open-port")
        self.assertEqual(finding.severity, "low")

    def test_does_not_flag_closed_port(self):
        finding = check_unidentified_open_port(
            target="192.0.2.1",
            port=9999,
            protocol="tcp",
            state="closed",
            service=None,
        )
        self.assertIsNone(finding)

    def test_does_not_flag_identified_service(self):
        finding = check_unidentified_open_port(
            target="192.0.2.1",
            port=22,
            protocol="tcp",
            state="open",
            service="ssh",
        )
        self.assertIsNone(finding)


class CheckHttpsWithoutValidationTests(unittest.TestCase):
    def test_flags_https_observed(self):
        obs = HttpObservation(
            "192.0.2.1", 443, "https", "observed", 200, "OK",
            headers=(("Server", "nginx"),),
            tls=TlsObservation("TLSv1.3", "TLS_AES_256_GCM_SHA384", "a" * 64),
            evidence=(HttpEvidence("response", "HTTP 200 OK"),),
        )
        finding = check_https_without_validation("192.0.2.1", 443, obs)
        self.assertIsNotNone(finding)
        self.assertEqual(finding.check_id, "https-cert-not-validated")
        self.assertEqual(finding.severity, "low")
        self.assertEqual(finding.confidence, "confirmed")

    def test_does_not_flag_http(self):
        obs = HttpObservation(
            "192.0.2.1", 80, "http", "observed", 200, "OK",
            headers=(("Server", "nginx"),),
            evidence=(HttpEvidence("response", "HTTP 200 OK"),),
        )
        finding = check_https_without_validation("192.0.2.1", 80, obs)
        self.assertIsNone(finding)

    def test_does_not_flag_unreachable_https(self):
        obs = HttpObservation(
            "192.0.2.1", 443, "https", "unreachable",
            evidence=(HttpEvidence("tcp_connect", "refused"),),
        )
        finding = check_https_without_validation("192.0.2.1", 443, obs)
        self.assertIsNone(finding)


class CheckOldSshVersionTests(unittest.TestCase):
    def test_flags_old_ssh(self):
        finding = check_old_ssh_version(
            target="192.0.2.1",
            port=22,
            service="ssh",
            evidence_items=(("banner", "SSH-2.0-OpenSSH_4.2"),),
        )
        self.assertIsNotNone(finding)
        self.assertEqual(finding.check_id, "old-ssh-version")
        self.assertEqual(finding.severity, "medium")
        self.assertEqual(finding.confidence, "possible")

    def test_does_not_flag_modern_ssh(self):
        finding = check_old_ssh_version(
            target="192.0.2.1",
            port=22,
            service="ssh",
            evidence_items=(("banner", "SSH-2.0-OpenSSH_8.9"),),
        )
        self.assertIsNone(finding)

    def test_does_not_flag_non_ssh(self):
        finding = check_old_ssh_version(
            target="192.0.2.1",
            port=80,
            service="http",
            evidence_items=(("banner", "HTTP/1.1"),),
        )
        self.assertIsNone(finding)


class AssessSecurityTests(unittest.TestCase):
    def test_assess_security_returns_findings(self):
        scan_results = [
            ("192.0.2.1", 23, ScanResult("192.0.2.1", 23, "tcp", "open")),
        ]
        service_results = []
        http_results = []
        findings = assess_security("192.0.2.1", scan_results, service_results, http_results)
        # Telnet gera: unencrypted-protocol (medium) + unidentified-open-port (low).
        self.assertEqual(len(findings), 2)
        check_ids = {f.check_id for f in findings}
        self.assertIn("unencrypted-protocol", check_ids)
        self.assertIn("unidentified-open-port", check_ids)

    def test_assess_security_orders_by_severity(self):
        scan_results = [
            ("192.0.2.1", 23, ScanResult("192.0.2.1", 23, "tcp", "open")),
            ("192.0.2.1", 8080, ScanResult("192.0.2.1", 8080, "tcp", "open")),
        ]
        service_results = [
            (
                "192.0.2.1",
                8080,
                ServiceIdentification(
                    "192.0.2.1", 8080, "tcp", "identified", "http", "high",
                    evidence=(ServiceEvidence("banner", "HTTP/1.1"),),
                ),
            ),
        ]
        http_results = []
        findings = assess_security("192.0.2.1", scan_results, service_results, http_results)
        self.assertGreaterEqual(len(findings), 1)
        # Telnet (medium) deve vir antes de HTTP não padrão (info).
        severities = [f.severity for f in findings]
        self.assertTrue(
            severities.index("medium") < severities.index("info")
            if "info" in severities and "medium" in severities
            else True
        )

    def test_assess_security_no_findings(self):
        scan_results = [
            ("192.0.2.1", 443, ScanResult("192.0.2.1", 443, "tcp", "closed")),
        ]
        service_results = []
        http_results = []
        findings = assess_security("192.0.2.1", scan_results, service_results, http_results)
        self.assertEqual(len(findings), 0)

    def test_finding_serialization(self):
        finding = Finding(
            finding_id="SEC-TEST-1",
            target="192.0.2.1",
            port=22,
            protocol="tcp",
            check_id="test-check",
            title="Test finding",
            description="A test description",
            severity="low",
            confidence="possible",
            evidence="Some evidence",
            recommendation="Do something",
        )
        self.assertEqual(finding.severity, "low")
        self.assertEqual(finding.confidence, "possible")
        self.assertEqual(finding.limitations, ())

    def test_finding_rejects_invalid_severity(self):
        with self.assertRaises(ValueError):
            Finding(
                finding_id="SEC-TEST-1",
                target="192.0.2.1",
                port=None,
                protocol=None,
                check_id="test",
                title="T",
                description="D",
                severity="invalid",
                confidence="possible",
                evidence="E",
                recommendation="R",
            )

    def test_finding_rejects_invalid_confidence(self):
        with self.assertRaises(ValueError):
            Finding(
                finding_id="SEC-TEST-1",
                target="192.0.2.1",
                port=None,
                protocol=None,
                check_id="test",
                title="T",
                description="D",
                severity="low",
                confidence="invalid",
                evidence="E",
                recommendation="R",
            )


if __name__ == "__main__":
    unittest.main()
