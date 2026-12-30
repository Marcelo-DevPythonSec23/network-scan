"""Tests for reporting module (inventory and technical report)."""

import unittest

from reporting.models import AssetRecord, ExecutionRecord, ObservationHistory
from reporting.inventory import AssetInventory, generate_inventory_report
from reporting.report import TechnicalReport, generate_report


class AssetRecordTests(unittest.TestCase):
    def test_valid_asset_record(self):
        asset = AssetRecord(
            asset_id="host:192.0.2.1",
            address="192.0.2.1",
            hostname="lab.example",
            os_family="Linux/Unix",
            os_name="OpenSSH",
            os_confidence=0.5,
            services=("tcp/22",),
            open_ports=(22,),
        )
        self.assertEqual(asset.asset_id, "host:192.0.2.1")
        self.assertEqual(asset.address, "192.0.2.1")
        self.assertEqual(asset.os_confidence, 0.5)

    def test_asset_rejects_empty_ids(self):
        with self.assertRaises(ValueError):
            AssetRecord(asset_id="", address="192.0.2.1")
        with self.assertRaises(ValueError):
            AssetRecord(asset_id="host:1", address="")


class ExecutionRecordTests(unittest.TestCase):
    def test_valid_execution_record(self):
        record = ExecutionRecord(
            execution_id="exec-1",
            started_at="2026-12-01T00:00:00+00:00",
            command="scan",
            target="192.0.2.1",
            hosts_scanned=1,
            ports_probed=10,
            findings_count=2,
            vulnerabilities_count=1,
            status="completed",
        )
        self.assertEqual(record.execution_id, "exec-1")
        self.assertEqual(record.status, "completed")

    def test_execution_rejects_invalid_status(self):
        with self.assertRaises(ValueError):
            ExecutionRecord(
                execution_id="exec-1",
                started_at="2026-12-01T00:00:00+00:00",
                status="invalid",
            )


class ObservationHistoryTests(unittest.TestCase):
    def test_valid_observation_history(self):
        obs = ObservationHistory(
            observation_id="obs-1",
            execution_id="exec-1",
            target="192.0.2.1",
            observation_type="port-state",
            state="open",
            evidence="TCP/22 open",
            confidence=0.9,
        )
        self.assertEqual(obs.target, "192.0.2.1")
        self.assertEqual(obs.state, "open")


class AssetInventoryTests(unittest.TestCase):
    def test_add_and_get_asset(self):
        inventory = AssetInventory()
        asset = inventory.add_or_update_asset(
            asset_id="host:192.0.2.1",
            address="192.0.2.1",
            os_family="Linux/Unix",
            os_name="OpenSSH",
            os_confidence=0.5,
            services=("tcp/22",),
            open_ports=(22,),
        )
        self.assertEqual(inventory.asset_count(), 1)
        self.assertEqual(inventory.get_asset("host:192.0.2.1"), asset)

    def test_update_asset_merges_services(self):
        inventory = AssetInventory()
        inventory.add_or_update_asset(
            asset_id="host:192.0.2.1",
            address="192.0.2.1",
            services=("tcp/22",),
            open_ports=(22,),
        )
        inventory.add_or_update_asset(
            asset_id="host:192.0.2.1",
            address="192.0.2.1",
            services=("tcp/80",),
            open_ports=(80,),
        )
        asset = inventory.get_asset("host:192.0.2.1")
        self.assertEqual(asset.observation_count, 2)
        self.assertIn("tcp/22", asset.services)
        self.assertIn("tcp/80", asset.services)
        self.assertIn(22, asset.open_ports)
        self.assertIn(80, asset.open_ports)

    def test_inventory_to_dict(self):
        inventory = AssetInventory()
        inventory.add_or_update_asset(
            asset_id="host:192.0.2.1",
            address="192.0.2.1",
            os_family="Linux/Unix",
        )
        data = inventory.to_dict()
        self.assertEqual(len(data["assets"]), 1)
        self.assertEqual(data["assets"][0]["address"], "192.0.2.1")

    def test_inventory_summary(self):
        inventory = AssetInventory()
        inventory.add_or_update_asset(
            asset_id="host:192.0.2.1",
            address="192.0.2.1",
            open_ports=(22, 80),
        )
        summary = inventory.summary()
        self.assertIn("Ativos no inventário: 1", summary)
        self.assertIn("192.0.2.1", summary)


class TechnicalReportTests(unittest.TestCase):
    def test_valid_report(self):
        report = TechnicalReport(
            report_id="report-1",
            title="Test Report",
        )
        self.assertEqual(report.report_id, "report-1")
        self.assertEqual(report.title, "Test Report")

    def test_report_add_execution(self):
        report = TechnicalReport(
            report_id="report-1",
            title="Test Report",
        )
        report.add_execution(
            execution_id="exec-1",
            command="scan",
            target="192.0.2.1",
            hosts_scanned=1,
            ports_probed=10,
            findings_count=2,
            vulnerabilities_count=1,
        )
        self.assertEqual(report.inventory.execution_count(), 1)

    def test_report_add_asset(self):
        report = TechnicalReport(
            report_id="report-1",
            title="Test Report",
        )
        report.add_asset(
            asset_id="host:192.0.2.1",
            address="192.0.2.1",
            open_ports=(22,),
        )
        self.assertEqual(report.inventory.asset_count(), 1)

    def test_report_add_finding_and_vulnerability(self):
        report = TechnicalReport(
            report_id="report-1",
            title="Test Report",
        )
        report.add_finding("high")
        report.add_vulnerability("medium")
        self.assertEqual(report.severity_counts["high"], 1)
        self.assertEqual(report.vuln_counts["medium"], 1)

    def test_report_to_dict(self):
        report = TechnicalReport(
            report_id="report-1",
            title="Test Report",
        )
        report.add_asset(
            asset_id="host:192.0.2.1",
            address="192.0.2.1",
        )
        data = report.to_dict()
        self.assertEqual(data["report_id"], "report-1")
        self.assertEqual(data["title"], "Test Report")
        self.assertEqual(data["summary"]["assets"], 1)

    def test_report_summary(self):
        report = TechnicalReport(
            report_id="report-1",
            title="Test Report",
        )
        report.add_asset(
            asset_id="host:192.0.2.1",
            address="192.0.2.1",
            open_ports=(22,),
        )
        summary = report.summary()
        self.assertIn("Relatório Técnico: Test Report", summary)
        self.assertIn("ID: report-1", summary)


class GenerateReportTests(unittest.TestCase):
    def test_generate_report_json(self):
        report = TechnicalReport(
            report_id="report-1",
            title="Test Report",
        )
        report.add_asset(
            asset_id="host:192.0.2.1",
            address="192.0.2.1",
        )
        json_str = generate_report(report, "json")
        self.assertIn("report-1", json_str)
        self.assertIn("Test Report", json_str)

    def test_generate_report_csv(self):
        report = TechnicalReport(
            report_id="report-1",
            title="Test Report",
        )
        csv_str = generate_report(report, "csv")
        self.assertIn("report_id", csv_str)
        self.assertIn("report-1", csv_str)

    def test_generate_inventory_report_json(self):
        inventory = AssetInventory()
        inventory.add_or_update_asset(
            asset_id="host:192.0.2.1",
            address="192.0.2.1",
        )
        json_str = generate_inventory_report(inventory, "json")
        self.assertIn("192.0.2.1", json_str)

    def test_generate_inventory_report_csv(self):
        inventory = AssetInventory()
        inventory.add_or_update_asset(
            asset_id="host:192.0.2.1",
            address="192.0.2.1",
        )
        csv_str = generate_inventory_report(inventory, "csv")
        self.assertIn("asset_id", csv_str)
        self.assertIn("192.0.2.1", csv_str)


if __name__ == "__main__":
    unittest.main()
