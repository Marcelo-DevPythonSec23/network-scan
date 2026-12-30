"""Tests for the network vulnerability intelligence base and engine.

Covers persistence, idempotent seeding, query filters, pagination, the
evidence-based assessment engine states, and SQL-injection safety
(AGENTS.md §8).
"""

import os
import tempfile
import unittest
from argparse import Namespace
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from unittest.mock import patch

import main
from assessment.vuln_engine import (
    VulnerabilityAssessment,
    VulnerabilityEvidence,
    assess_target,
    assess_vulnerability,
)
from knowledge.database import KnowledgeDatabase
from knowledge.vuln_models import (
    AffectedProduct,
    AffectedVersion,
    DetectionMethod,
    FixedVersion,
    Vulnerability,
    VulnerabilityCondition,
    VulnerabilityReference,
    VulnerabilitySource,
)
from knowledge.vuln_repository import (
    VulnerabilityNotFoundError,
    VulnerabilityRepository,
)
from knowledge.vuln_seed import build_seed_vulnerabilities


class _BaseDbTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._temp = tempfile.NamedTemporaryFile(suffix=".sqlite3", delete=False)
        self._temp.close()
        os.environ["NETWORK_SCANNER_DB_PATH"] = self._temp.name
        self.database = KnowledgeDatabase()
        self.repository = VulnerabilityRepository(self.database)

    def tearDown(self) -> None:
        self.database.close()
        if "NETWORK_SCANNER_DB_PATH" in os.environ:
            del os.environ["NETWORK_SCANNER_DB_PATH"]
        if os.path.exists(self._temp.name):
            os.remove(self._temp.name)

    def _seed(self) -> None:
        for vulnerability in build_seed_vulnerabilities():
            self.repository.save_vulnerability(vulnerability)


class SchemaAndSeedTests(_BaseDbTestCase):
    def test_existing_tables_are_preserved(self):
        tables = {
            row[0]
            for row in self.database.connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
        self.assertIn("ports", tables)
        self.assertIn("profiles", tables)
        self.assertIn("profile_ports", tables)
        self.assertIn("vulnerabilities", tables)

    def test_schema_version_is_recorded(self):
        self.assertEqual(self.database.vulnerability_schema_version(), 1)

    def test_seeding_is_idempotent(self):
        self._seed()
        first = self.repository.count()
        self._seed()
        self.assertEqual(self.repository.count(), first)
        self.assertEqual(first, 4)

    def test_seeded_records_carry_primary_sources(self):
        self._seed()
        record = self.repository.get_vulnerability("CVE-2024-6387")
        self.assertTrue(record["references"])
        kinds = {reference["kind"] for reference in record["references"]}
        self.assertIn("cve", kinds)
        self.assertGreaterEqual(len(record["affected_versions"]), 1)


class VulnerabilityModelTests(unittest.TestCase):
    def _record(self, **overrides) -> Vulnerability:
        values = {
            "cve_id": "CVE-2024-9999",
            "name": "Test vulnerability",
            "description": "A description for testing.",
            "published_date": "2024-01-01",
            "updated_date": None,
            "severity": "high",
            "cvss": 7.5,
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "cwe": "CWE-416",
            "vendor": "TestVendor",
            "product": "TestProduct",
            "component": "",
            "affected_versions": (
                AffectedVersion(
                    product=AffectedProduct(vendor="TestVendor", product="TestProduct"),
                    version_spec="< 2.0.0",
                ),
            ),
            "fixed_versions": (
                FixedVersion(
                    product=AffectedProduct(vendor="TestVendor", product="TestProduct"),
                    version_spec="2.0.0",
                ),
            ),
            "conditions": (
                VulnerabilityCondition(description="Condition one"),
            ),
            "impact": "Impact text.",
            "categories": ("DNS",),
            "protocols": ("UDP",),
            "remote_detection": "possible",
            "exploitation_status": "none_observed",
            "known_exploited": False,
            "detection_methods": (
                DetectionMethod(
                    name="test-method",
                    description="Method description.",
                    remote_detection="possible",
                ),
            ),
            "limitations": ("A limitation.",),
            "references": (
                VulnerabilityReference(url="https://example.com/advisory", kind="advisory"),
            ),
            "source": VulnerabilitySource(
                kind="official", description="test advisory"
            ),
        }
        values.update(overrides)
        return Vulnerability(**values)  # type: ignore[arg-type]

    def test_valid_record_is_accepted(self):
        record = self._record()
        self.assertEqual(record.cve_id, "CVE-2024-9999")

    def test_invalid_cve_id_is_rejected(self):
        for invalid in ("CVE-2024", "CVE-24-0001", "2024-0001", ""):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                self._record(cve_id=invalid)

    def test_cvss_out_of_range_is_rejected(self):
        for invalid in (-0.1, 10.1):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                self._record(cvss=invalid)

    def test_missing_reference_is_rejected(self):
        with self.assertRaises(ValueError):
            self._record(references=())

    def test_malformed_reference_url_is_rejected(self):
        with self.assertRaises(ValueError):
            self._record(references=(
                VulnerabilityReference(url="ftp://example.com", kind="advisory"),
            ))

    def test_invalid_severity_is_rejected(self):
        with self.assertRaises(ValueError):
            self._record(severity="extreme")

    def test_malformed_cwe_is_rejected(self):
        with self.assertRaises(ValueError):
            self._record(cwe="CWE-abc")


class PersistenceTests(_BaseDbTestCase):
    def _record(self, cve_id: str = "CVE-2024-8888") -> Vulnerability:
        return Vulnerability(
            cve_id=cve_id,
            name="Persisted test",
            description="Description.",
            published_date="2024-02-02",
            updated_date=None,
            severity="medium",
            cvss=None,
            cvss_vector=None,
            cwe=None,
            vendor="V",
            product="P",
            component="C",
            affected_versions=(
                AffectedVersion(
                    product=AffectedProduct(vendor="V", product="P"),
                    version_spec="< 3.0",
                ),
            ),
            fixed_versions=(),
            conditions=(),
            impact="Impact.",
            categories=("SSH",),
            protocols=("SSH",),
            remote_detection="inconclusive",
            exploitation_status="unknown",
            known_exploited=False,
            detection_methods=(),
            limitations=("limit",),
            references=(
                VulnerabilityReference(url="https://example.com/a", kind="cve"),
            ),
            source=VulnerabilitySource(
                kind="unverified", description="unverified source"
            ),
        )

    def test_save_and_get_round_trip(self):
        record = self._record()
        self.repository.save_vulnerability(record)
        fetched = self.repository.get_vulnerability(record.cve_id)
        self.assertEqual(fetched["name"], "Persisted test")
        self.assertEqual(fetched["categories"], ["SSH"])
        self.assertEqual(fetched["source"]["kind"], "unverified")
        self.assertIsNone(fetched["cvss"])

    def test_duplicate_save_replaces_without_duplicating(self):
        record = self._record()
        self.repository.save_vulnerability(record)
        self.repository.save_vulnerability(record)
        self.assertEqual(self.repository.count(), 1)

    def test_unknown_cve_raises_lookup(self):
        with self.assertRaises(VulnerabilityNotFoundError):
            self.repository.get_vulnerability("CVE-1999-0001")


class QueryTests(_BaseDbTestCase):
    def setUp(self) -> None:
        super().setUp()
        self._seed()

    def test_list_pagination(self):
        page_one = self.repository.list_vulnerabilities(limit=2, offset=0)
        page_two = self.repository.list_vulnerabilities(limit=2, offset=2)
        self.assertEqual(len(page_one), 2)
        self.assertEqual(len(page_two), 2)
        self.assertNotEqual(page_one[0]["cve_id"], page_two[0]["cve_id"])

    def test_list_rejects_invalid_pagination(self):
        for kwargs in ({"limit": 0}, {"limit": 101}, {"offset": -1}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                self.repository.list_vulnerabilities(**kwargs)

    def test_search_by_category(self):
        rows = self.repository.search_vulnerabilities(category="SSH")
        self.assertEqual([row["cve_id"] for row in rows], ["CVE-2024-6387"])

    def test_search_by_severity(self):
        rows = self.repository.search_vulnerabilities(severity="critical")
        self.assertEqual(len(rows), 2)

    def test_search_by_keyword(self):
        rows = self.repository.search_vulnerabilities(keyword="regreSSHion")
        self.assertEqual([row["cve_id"] for row in rows], ["CVE-2024-6387"])

    def test_search_by_verification_status(self):
        rows = self.repository.search_vulnerabilities(verification_status="secondary")
        self.assertEqual([row["cve_id"] for row in rows], ["CVE-2026-143152"])

    def test_search_rejects_invalid_severity(self):
        with self.assertRaises(ValueError):
            self.repository.search_vulnerabilities(severity="extreme")

    def test_search_is_sql_injection_safe(self):
        # A quote/UNION attempt must be treated as literal text, never executed.
        rows = self.repository.search_vulnerabilities(
            keyword="' OR 1=1 --", product="' UNION SELECT * FROM ports --"
        )
        self.assertEqual(rows, [])

    def test_stats_are_not_invented_on_empty_base(self):
        empty = VulnerabilityRepository(
            KnowledgeDatabase(path=":memory:")
        )
        stats = empty.stats()
        self.assertEqual(stats["total"], 0)
        self.assertEqual(stats["by_severity"], {})

    def test_stats_report_real_counts(self):
        stats = self.repository.stats()
        self.assertEqual(stats["total"], 4)
        self.assertEqual(stats["by_severity"]["critical"], 2)
        self.assertEqual(stats["known_exploited"], 1)
        self.assertEqual(stats["by_year"]["2024"], 2)


class AssessmentEngineTests(_BaseDbTestCase):
    def setUp(self) -> None:
        super().setUp()
        self._seed()

    def test_remote_banner_in_affected_range_is_possible_not_confirmed(self):
        evidence = VulnerabilityEvidence(
            target="192.0.2.10", port=22, product="OpenSSH",
            observed_version="9.7p1", service="ssh",
            method="passive-banner", reliability="remote",
        )
        assessment = assess_vulnerability(evidence, self.repository, "CVE-2024-6387")
        self.assertEqual(assessment.state, "POSSIBLE")
        self.assertIn("backport", assessment.justification)

    def test_authenticated_inventory_can_confirm(self):
        evidence = VulnerabilityEvidence(
            target="192.0.2.10", port=22, product="OpenSSH",
            observed_version="9.7p1", service="ssh",
            method="ssh -V", reliability="authenticated",
        )
        assessment = assess_vulnerability(evidence, self.repository, "CVE-2024-6387")
        self.assertEqual(assessment.state, "CONFIRMED")

    def test_fixed_version_is_marked_patched(self):
        evidence = VulnerabilityEvidence(
            target="192.0.2.10", port=22, product="OpenSSH",
            observed_version="9.8p1", service="ssh",
            method="passive-banner", reliability="remote",
        )
        assessment = assess_vulnerability(evidence, self.repository, "CVE-2024-6387")
        self.assertEqual(assessment.state, "PATCHED")

    def test_missing_version_is_inconclusive(self):
        evidence = VulnerabilityEvidence(
            target="192.0.2.10", port=22, product="OpenSSH",
            service="ssh", method="port-scan",
        )
        assessment = assess_vulnerability(evidence, self.repository, "CVE-2024-6387")
        self.assertEqual(assessment.state, "INCONCLUSIVE")
        self.assertIn("exposure is not confirmation", assessment.justification)

    def test_absent_preconditions_yield_not_affected(self):
        evidence = VulnerabilityEvidence(
            target="192.0.2.10", port=137, product="Samba",
            observed_version="4.20.0", method="scan",
            conditions_not_observed=("wins support", "wins hook", "server role"),
        )
        assessment = assess_vulnerability(evidence, self.repository, "CVE-2025-10230")
        self.assertEqual(assessment.state, "NOT_AFFECTED")

    def test_open_port_alone_is_never_confirmed(self):
        evidence = VulnerabilityEvidence(
            target="192.0.2.10", port=445, product="Samba",
            method="port-scan",
        )
        assessment = assess_vulnerability(evidence, self.repository, "CVE-2025-10230")
        self.assertNotEqual(assessment.state, "CONFIRMED")

    def test_different_product_does_not_apply(self):
        evidence = VulnerabilityEvidence(
            target="192.0.2.10", port=22, product="Dropbear",
            observed_version="9.7p1", method="banner",
        )
        assessment = assess_vulnerability(evidence, self.repository, "CVE-2024-6387")
        self.assertEqual(assessment.state, "NOT_AFFECTED")

    def test_assessment_rejects_empty_justification(self):
        with self.assertRaises(ValueError):
            VulnerabilityAssessment(
                cve_id="CVE-2024-6387",
                state="POSSIBLE",
                justification="",
                evidence=VulnerabilityEvidence(target="192.0.2.10", port=22),
            )

    def test_assessment_rejects_unknown_state(self):
        with self.assertRaises(ValueError):
            VulnerabilityAssessment(
                cve_id="CVE-2024-6387",
                state="MAYBE",  # type: ignore[arg-type]
                justification="x",
                evidence=VulnerabilityEvidence(target="192.0.2.10", port=22),
            )

    def test_evidence_rejects_bad_reliability(self):
        with self.assertRaises(ValueError):
            VulnerabilityEvidence(
                target="192.0.2.10", port=22, reliability="guessed",  # type: ignore[arg-type]
            )

    def test_assess_target_scans_matching_product(self):
        evidence = VulnerabilityEvidence(
            target="192.0.2.10", port=22, product="OpenSSH",
            observed_version="9.6p1", method="banner",
        )
        assessments = assess_target(evidence, self.repository)
        self.assertEqual(len(assessments), 1)
        self.assertEqual(assessments[0].cve_id, "CVE-2024-6387")


class _CliBase(_BaseDbTestCase):
    def _run(self, args: Namespace):
        stdout, stderr = StringIO(), StringIO()
        with (
            patch.object(main, "parse_args", return_value=args),
            patch.object(main, "show_banner"),
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            status = main.main()
        return status, stdout.getvalue(), stderr.getvalue()

    def _args(self, **values) -> Namespace:
        defaults = {
            "command": "cve",
            "cve_command": "list",
            "limit": 20,
            "offset": 0,
            "sort": "cve",
            "keyword": None,
            "product": None,
            "vendor": None,
            "category": None,
            "protocol": None,
            "severity": None,
            "cwe": None,
            "year": None,
            "exploitation_status": None,
            "verification_status": None,
            "cve_id": None,
            "verbose": False,
            "format": "text",
        }
        defaults.update(values)
        return Namespace(**defaults)


class CveCliTests(_CliBase):
    def setUp(self) -> None:
        super().setUp()
        self._seed()

    def test_list_shows_records(self):
        status, stdout, stderr = self._run(self._args())
        self.assertEqual(status, 0)
        self.assertIn("CVE-2024-6387", stdout)
        self.assertIn("total 4", stderr)

    def test_list_json_output(self):
        status, stdout, _ = self._run(self._args(format="json"))
        self.assertEqual(status, 0)
        import json
        payload = json.loads(stdout)
        self.assertEqual(len(payload), 4)
        self.assertEqual(payload[0]["cve_id"].startswith("CVE-"), True)

    def test_show_presents_full_record(self):
        status, stdout, _ = self._run(self._args(cve_command="show", cve_id="CVE-2025-10230"))
        self.assertEqual(status, 0)
        self.assertIn("wins support", stdout)
        self.assertIn("samba.org", stdout)

    def test_show_unknown_cve_returns_two(self):
        status, stdout, stderr = self._run(
            self._args(cve_command="show", cve_id="CVE-1999-9999")
        )
        self.assertEqual(status, 2)
        self.assertEqual(stdout, "")
        self.assertIn("not found", stderr)

    def test_search_filters_by_category(self):
        status, stdout, _ = self._run(self._args(cve_command="search", category="SSH"))
        self.assertEqual(status, 0)
        self.assertIn("CVE-2024-6387", stdout)
        self.assertNotIn("CVE-2025-10230", stdout)

    def test_search_with_no_match(self):
        status, stdout, _ = self._run(self._args(cve_command="search", keyword="zzz-nomatch"))
        self.assertEqual(status, 0)
        self.assertIn("no vulnerabilities matched", stdout)

    def test_invalid_limit_returns_two(self):
        status, _, stderr = self._run(self._args(limit=500))
        self.assertEqual(status, 2)
        self.assertIn("limit must be between 1 and 100", stderr)

    def test_stats_are_presented(self):
        status, stdout, _ = self._run(self._args(cve_command="stats"))
        self.assertEqual(status, 0)
        self.assertIn("total CVEs: 4", stdout)
        self.assertIn("known exploited: 1", stdout)

    def test_missing_cve_subcommand_returns_two(self):
        status, _, stderr = self._run(self._args(cve_command=None))
        self.assertEqual(status, 2)
        self.assertIn("cve subcommand required", stderr)


class CveCliEmptyBaseTests(_CliBase):
    def test_list_on_empty_base(self):
        status, stdout, _ = self._run(self._args())
        self.assertEqual(status, 0)
        self.assertIn("no vulnerabilities stored", stdout)

    def test_stats_on_empty_base_does_not_invent_numbers(self):
        status, stdout, _ = self._run(self._args(cve_command="stats"))
        self.assertEqual(status, 0)
        self.assertIn("empty", stdout)
        self.assertNotIn("total CVEs: 4", stdout)
