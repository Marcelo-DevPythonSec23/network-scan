"""Tests for vulnerability assessment module."""

import unittest

from discovery.result import ScanResult
from fingerprint.service import ServiceIdentification
from fingerprint.service import ServiceEvidence
from fingerprint.http import HttpObservation
from fingerprint.http import HttpEvidence
from fingerprint.http import TlsObservation
from fingerprint.OS import OSFingerprint
from fingerprint.OS import OSEvidence
from vuln.vulnerability import Vulnerability, VulnSeverity, VulnConfidence
from vuln.checks import (
    check_outdated_ssh,
    check_obsolete_tls,
    check_admin_interface_exposed,
    check_https_no_cert_validation,
    check_service_version_disclosure,
    assess_vulnerabilities,
)


class CheckOutdatedSSHTests(unittest.TestCase):
    def test_flags_old_ssh(self):
        finding = check_outdated_ssh(
            target="192.0.2.1",
            port=22,
            service="ssh",
            evidence_items=(("banner", "SSH-2.0-OpenSSH_4.2"),),
        )
        self.assertIsNotNone(finding)
        self.assertEqual(finding.vuln_id, "VULN-OLD-SSH-192.0.2.1:22")
        self.assertEqual(finding.severity, "medium")
        self.assertEqual(finding.confidence, "possible")

    def test_does_not_flag_modern_ssh(self):
        finding = check_outdated_ssh(
            target="192.0.2.1",
            port=22,
            service="ssh",
            evidence_items=(("banner", "SSH-2.0-OpenSSH_8.9"),),
        )
        self.assertIsNone(finding)

    def test_does_not_flag_non_ssh(self):
        finding = check_outdated_ssh(
            target="192.0.2.1",
            port=80,
            service="http",
            evidence_items=(("banner", "HTTP/1.1"),),
        )
        self.assertIsNone(finding)


class CheckObsoleteTLSTests(unittest.TestCase):
    def test_flags_sslv3(self):
        obs = HttpObservation(
            "192.0.2.1", 443, "https", "observed", 200, "OK",
            headers=(("Server", "nginx"),),
            tls=TlsObservation("SSLv3", "TLS_RSA_WITH_RC4_128_SHA"),
            evidence=(HttpEvidence("response", "HTTP 200 OK"),),
        )
        finding = check_obsolete_tls("192.0.2.1", 443, obs)
        self.assertIsNotNone(finding)
        self.assertEqual(finding.severity, "high")

    def test_flags_tlsv1(self):
        obs = HttpObservation(
            "192.0.2.1", 443, "https", "observed", 200, "OK",
            headers=(("Server", "nginx"),),
            tls=TlsObservation("TLSv1", "TLS_RSA_WITH_AES_128_CBC_SHA"),
            evidence=(HttpEvidence("response", "HTTP 200 OK"),),
        )
        finding = check_obsolete_tls("192.0.2.1", 443, obs)
        self.assertIsNotNone(finding)
        self.assertEqual(finding.severity, "medium")

    def test_does_not_flag_tlsv12(self):
        obs = HttpObservation(
            "192.0.2.1", 443, "https", "observed", 200, "OK",
            headers=(("Server", "nginx"),),
            tls=TlsObservation("TLSv1.2", "TLS_AES_256_GCM_SHA384"),
            evidence=(HttpEvidence("response", "HTTP 200 OK"),),
        )
        finding = check_obsolete_tls("192.0.2.1", 443, obs)
        self.assertIsNone(finding)

    def test_does_not_flag_http(self):
        obs = HttpObservation(
            "192.0.2.1", 80, "http", "observed", 200, "OK",
            headers=(("Server", "nginx"),),
            evidence=(HttpEvidence("response", "HTTP 200 OK"),),
        )
        finding = check_obsolete_tls("192.0.2.1", 80, obs)
        self.assertIsNone(finding)


class CheckAdminInterfaceTests(unittest.TestCase):
    def test_flags_admin_port(self):
        finding = check_admin_interface_exposed(
            target="192.0.2.1",
            port=8080,
            protocol="tcp",
            state="open",
            service=None,
        )
        self.assertIsNotNone(finding)
        self.assertEqual(finding.severity, "medium")
        self.assertEqual(finding.confidence, "possible")

    def test_does_not_flag_closed_port(self):
        finding = check_admin_interface_exposed(
            target="192.0.2.1",
            port=8080,
            protocol="tcp",
            state="closed",
            service=None,
        )
        self.assertIsNone(finding)

    def test_does_not_flag_non_admin_port(self):
        finding = check_admin_interface_exposed(
            target="192.0.2.1",
            port=80,
            protocol="tcp",
            state="open",
            service=None,
        )
        self.assertIsNone(finding)


class CheckHTTPSNoCertValidationTests(unittest.TestCase):
    def test_flags_https(self):
        obs = HttpObservation(
            "192.0.2.1", 443, "https", "observed", 200, "OK",
            headers=(("Server", "nginx"),),
            tls=TlsObservation("TLSv1.3", "TLS_AES_256_GCM_SHA384", "a" * 64),
            evidence=(HttpEvidence("response", "HTTP 200 OK"),),
        )
        finding = check_https_no_cert_validation("192.0.2.1", 443, obs)
        self.assertIsNotNone(finding)
        self.assertEqual(finding.severity, "low")
        self.assertEqual(finding.confidence, "confirmed")

    def test_does_not_flag_http(self):
        obs = HttpObservation(
            "192.0.2.1", 80, "http", "observed", 200, "OK",
            headers=(("Server", "nginx"),),
            evidence=(HttpEvidence("response", "HTTP 200 OK"),),
        )
        finding = check_https_no_cert_validation("192.0.2.1", 80, obs)
        self.assertIsNone(finding)


class CheckServiceVersionDisclosureTests(unittest.TestCase):
    def test_flags_version_disclosure(self):
        finding = check_service_version_disclosure(
            target="192.0.2.1",
            port=22,
            service="ssh",
            evidence_items=(("banner", "SSH-2.0-OpenSSH_8.9"),),
        )
        self.assertIsNotNone(finding)
        self.assertEqual(finding.severity, "low")
        self.assertEqual(finding.confidence, "possible")

    def test_does_not_flag_no_version(self):
        finding = check_service_version_disclosure(
            target="192.0.2.1",
            port=22,
            service="ssh",
            evidence_items=(("banner", "SSH protocol"),),
        )
        self.assertIsNone(finding)

    def test_does_not_flag_no_service(self):
        finding = check_service_version_disclosure(
            target="192.0.2.1",
            port=22,
            service=None,
            evidence_items=(("banner", "SSH-2.0-OpenSSH_8.9"),),
        )
        self.assertIsNone(finding)


class AssessVulnerabilitiesTests(unittest.TestCase):
    def test_assess_returns_findings(self):
        scan_results = [
            ("192.0.2.1", 8080, ScanResult("192.0.2.1", 8080, "tcp", "open")),
        ]
        service_results = []
        http_results = []
        os_results = []
        vulns = assess_vulnerabilities(
            "192.0.2.1", scan_results, service_results, http_results, os_results
        )
        self.assertEqual(len(vulns), 1)
        self.assertEqual(vulns[0].vuln_id, "VULN-ADMIN-EXPOSED-192.0.2.1:8080")

    def test_assess_orders_by_severity(self):
        scan_results = [
            ("192.0.2.1", 443, ScanResult("192.0.2.1", 443, "tcp", "open")),
            ("192.0.2.1", 8080, ScanResult("192.0.2.1", 8080, "tcp", "open")),
        ]
        service_results = []
        http_results = [
            (
                "192.0.2.1", 443,
                HttpObservation(
                    "192.0.2.1", 443, "https", "observed", 200, "OK",
                    tls=TlsObservation("SSLv3", "TLS_RSA_WITH_RC4_128_SHA"),
                    evidence=(HttpEvidence("response", "HTTP 200 OK"),),
                ),
            ),
        ]
        os_results = []
        vulns = assess_vulnerabilities(
            "192.0.2.1", scan_results, service_results, http_results, os_results
        )
        self.assertGreaterEqual(len(vulns), 1)
        # TLS obsoleto (high) deve vir antes de admin exposto (medium).
        severities = [v.severity for v in vulns]
        if "high" in severities and "medium" in severities:
            self.assertTrue(severities.index("high") < severities.index("medium"))

    def test_assess_no_findings(self):
        scan_results = [
            ("192.0.2.1", 443, ScanResult("192.0.2.1", 443, "tcp", "closed")),
        ]
        service_results = []
        http_results = []
        os_results = []
        vulns = assess_vulnerabilities(
            "192.0.2.1", scan_results, service_results, http_results, os_results
        )
        self.assertEqual(len(vulns), 0)

    def test_vulnerability_serialization(self):
        vuln = Vulnerability(
            vuln_id="VULN-TEST-1",
            cve_id="CVE-2024-1234",
            target="192.0.2.1",
            port=443,
            protocol="tcp",
            title="Test vulnerability",
            description="A test description",
            severity="high",
            confidence="probable",
            evidence="Some evidence",
            recommendation="Do something",
            references=("https://example.com/",),
        )
        self.assertEqual(vuln.severity, "high")
        self.assertEqual(vuln.confidence, "probable")
        self.assertEqual(vuln.cve_id, "CVE-2024-1234")
        self.assertEqual(vuln.references, ("https://example.com/",))

    def test_vulnerability_rejects_invalid_severity(self):
        with self.assertRaises(ValueError):
            Vulnerability(
                vuln_id="VULN-TEST-1",
                cve_id=None,
                target="192.0.2.1",
                port=None,
                protocol=None,
                title="T",
                description="D",
                severity="invalid",
                confidence="possible",
                evidence="E",
                recommendation="R",
            )

    def test_vulnerability_rejects_invalid_confidence(self):
        with self.assertRaises(ValueError):
            Vulnerability(
                vuln_id="VULN-TEST-1",
                cve_id=None,
                target="192.0.2.1",
                port=None,
                protocol=None,
                title="T",
                description="D",
                severity="low",
                confidence="invalid",
                evidence="E",
                recommendation="R",
            )


if __name__ == "__main__":
    unittest.main()
