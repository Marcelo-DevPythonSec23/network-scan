"""Carregador de dados e exportador estático do dashboard (sem Streamlit/Plotly)."""

from __future__ import annotations

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from experiments.dashboard import data_loader as dl
from experiments.dashboard import static_export


def _write_processed(root: Path, campaign: str, *, n_runs_valid: int = 2) -> None:
    out_dir = root / campaign
    out_dir.mkdir(parents=True)
    (out_dir / "test_summary.csv").write_text(
        "campaign_id,test_id,metric,unit,n_runs,n_missing,mean,median,min,max,stdev,variance,"
        "p50,p90,p95,p99,iqr,cv,ci95_low,ci95_high,source_run_ids\n"
        f"{campaign},THR-001,throughput.packets_per_second,,2,0,100.0,100.0,90.0,110.0,"
        "14.1,200.0,100.0,108.0,109.0,109.8,10.0,0.14,,,r000-a r001-b\n",
        encoding="utf-8")
    (out_dir / "group_summary.csv").write_text(
        "campaign_id,category,n_cases,n_passed,n_failed,n_error,n_skipped,n_timeout,"
        "n_not_executed,pass_rate\n"
        f"{campaign},THR,50,1,0,0,0,0,49,0.02\n", encoding="utf-8")
    (out_dir / "distributions.csv").write_text(
        "campaign_id,test_id,run_id,metric,value\n"
        f"{campaign},THR-001,r000-a,throughput.packets_per_second,90.0\n"
        f"{campaign},THR-001,r001-b,throughput.packets_per_second,110.0\n", encoding="utf-8")
    (out_dir / "anomalies.csv").write_text(
        "campaign_id,test_id,metric,run_id,value,median,iqr,deviation_iqr,rule\n",
        encoding="utf-8")
    (out_dir / "aggregate_metrics.json").write_text(json.dumps({
        "campaign_id": campaign, "total_cases": 400, "passed": 1, "failed": 0, "error": 0,
        "skipped": 0, "timeout": 0, "not_executed": 399, "overall_pass_rate": 0.0025,
        "completion_rate": 0.0025, "by_group": {"THR": {
            "category": "THR", "n_cases": 50, "n_passed": 1, "n_failed": 0, "n_error": 0,
            "n_skipped": 0, "n_timeout": 0, "n_not_executed": 49, "pass_rate": 0.02}},
    }), encoding="utf-8")
    (out_dir / "dataset_manifest.json").write_text(json.dumps({
        "campaign_id": campaign, "generated_utc": "2026-12-31T00:00:00+00:00",
        "analyzer_version": "0.1.0", "source_raw_path": "x", "n_runs_total": n_runs_valid,
        "n_runs_valid": n_runs_valid, "n_runs_invalid": 0, "validation_errors": [], "outputs": [],
    }), encoding="utf-8")


class DataLoaderTests(unittest.TestCase):
    def test_list_campaigns_empty_root(self):
        with TemporaryDirectory() as tmp:
            self.assertEqual(dl.list_campaigns(Path(tmp) / "missing"), [])

    def test_load_campaign_coerces_numbers_and_blanks(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_processed(root, "c1")
            self.assertEqual(dl.list_campaigns(root), ["c1"])
            data = dl.load_campaign("c1", root)
            row = data.test_summary[0]
            self.assertEqual(row["n_runs"], 2)
            self.assertIsInstance(row["mean"], float)
            self.assertIsNone(row["ci95_low"])  # coluna vazia no CSV

    def test_metric_values_and_metrics_for_test(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_processed(root, "c1")
            data = dl.load_campaign("c1", root)
            values = dl.metric_values(data.distributions, "THR-001", "throughput.packets_per_second")
            self.assertEqual(sorted(values), [90.0, 110.0])
            self.assertEqual(dl.metrics_for_test(data.test_summary, "THR-001"),
                             ["throughput.packets_per_second"])

    def test_category_of(self):
        self.assertEqual(dl.category_of("THR-038"), "THR")

    def test_filter_rows(self):
        rows = [{"a": 1, "b": "x"}, {"a": 2, "b": "x"}]
        self.assertEqual(dl.filter_rows(rows, a=1), [{"a": 1, "b": "x"}])

    def test_most_complete_campaign_ignores_alphabetical_order(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_processed(root, "func1", n_runs_valid=400)
            _write_processed(root, "func1_fix_validation", n_runs_valid=10)
            campaigns = dl.list_campaigns(root)
            self.assertEqual(campaigns, ["func1", "func1_fix_validation"])  # ordem alfabética
            self.assertEqual(dl.most_complete_campaign(campaigns, root), "func1")

    def test_most_complete_campaign_empty_list(self):
        self.assertIsNone(dl.most_complete_campaign([]))


class StaticExportTests(unittest.TestCase):
    def test_render_includes_core_sections_without_optional_deps(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_processed(root, "c1")
            original = static_export.dl.PROCESSED
            static_export.dl.PROCESSED = root
            try:
                page = static_export.render("c1")
            finally:
                static_export.dl.PROCESSED = original
            self.assertIn("<html", page)
            self.assertIn("THR-001", page)
            self.assertIn("Resultado por grupo", page)
            self.assertIn("<svg", page)


if __name__ == "__main__":
    unittest.main()
