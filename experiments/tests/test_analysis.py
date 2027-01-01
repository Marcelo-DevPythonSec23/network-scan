"""Estatística, validação de dados brutos e agregação independente (experiments.analysis)."""

from __future__ import annotations

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from experiments.analysis import analyze, comparisons, statistics, validation


class StatisticsTests(unittest.TestCase):
    def test_percentile_matches_worker_nearest_rank(self):
        values = [float(v) for v in range(100, 0, -1)]
        self.assertEqual(statistics.percentile(values, 50), 50)
        self.assertEqual(statistics.percentile(values, 90), 90)
        self.assertEqual(statistics.percentile(values, 99), 99)

    def test_median_even_and_odd(self):
        self.assertEqual(statistics.median([1, 2, 3]), 2)
        self.assertEqual(statistics.median([1, 2, 3, 4]), 2.5)

    def test_variance_and_stdev_need_two_points(self):
        self.assertIsNone(statistics.variance([1.0]))
        self.assertIsNone(statistics.stdev([1.0]))
        self.assertAlmostEqual(statistics.stdev([1.0, 2.0, 3.0]), 1.0)

    def test_iqr(self):
        self.assertEqual(statistics.iqr([1, 2, 3, 4, 5, 6, 7, 8]), 4)

    def test_cv_is_none_when_mean_is_zero(self):
        self.assertIsNone(statistics.coefficient_of_variation([-1.0, 0.0, 1.0]))

    def test_bootstrap_ci_needs_at_least_three_runs(self):
        self.assertIsNone(statistics.bootstrap_ci_median([1.0, 2.0], seed=1))
        ci = statistics.bootstrap_ci_median([1.0, 2.0, 3.0, 4.0, 5.0], seed=1)
        self.assertIsNotNone(ci)
        self.assertLessEqual(ci[0], ci[1])

    def test_bootstrap_ci_is_reproducible_with_the_same_seed(self):
        values = [1.0, 5.0, 2.0, 9.0, 3.0, 7.0]
        first = statistics.bootstrap_ci_median(values, seed=42)
        second = statistics.bootstrap_ci_median(values, seed=42)
        self.assertEqual(first, second)

    def test_summarize_handles_empty_list(self):
        summary = statistics.summarize([], seed=1)
        self.assertTrue(all(value is None for value in summary.values()))

    def test_cliffs_delta_extremes(self):
        self.assertEqual(statistics.effect_size_cliffs_delta([1, 2, 3], [4, 5, 6]), 1.0)
        self.assertEqual(statistics.effect_size_cliffs_delta([4, 5, 6], [1, 2, 3]), -1.0)
        self.assertIsNone(statistics.effect_size_cliffs_delta([], [1]))


class ComparisonsTests(unittest.TestCase):
    def test_compare_flags_small_samples(self):
        result = comparisons.compare("baseline", [1.0], "candidate", [2.0], "metric")
        self.assertIsNotNone(result.note)

    def test_compare_by_independent_variable_uses_first_as_baseline(self):
        groups = {"10": [1.0, 1.0, 1.0], "100": [2.0, 2.0, 2.0], "1000": [4.0, 4.0, 4.0]}
        results = comparisons.compare_by_independent_variable(groups, "throughput")
        self.assertEqual([r.label_b for r in results], ["100", "1000"])
        self.assertEqual(results[0].median_diff, 1.0)
        self.assertEqual(results[1].median_diff, 3.0)


def _write_run(raw_root: Path, campaign: str, test_id: str, run_id: str, *, status="PASSED",
              metrics=None) -> None:
    run_dir = raw_root / campaign / test_id / run_id
    run_dir.mkdir(parents=True)
    (run_dir / "result.json").write_text(json.dumps({
        "campaign_id": campaign, "test_id": test_id, "run_id": run_id, "status": status,
        "failure_class": None, "reason": None, "assertions": [],
        "metrics": metrics or {"time.wall_seconds": 1.0}, "setup_seconds": 0.01,
        "finished_utc": "2026-12-31T00:00:00.000+00:00",
    }), encoding="utf-8")
    (run_dir / "metadata.json").write_text(json.dumps({
        "campaign_id": campaign, "test_id": test_id, "run_id": run_id, "schema_version": "1",
        "case_sha256": "0" * 64, "started_utc": "2026-12-31T00:00:00.000+00:00",
        "phase": "measured", "repetition": 0, "order_index": 0, "seed": 1, "fixture_sha256": None,
        "arguments": ["run"], "config_sha256": None, "sampling_interval_ms": 100,
        "git_commit": None, "git_branch": None, "git_dirty_files": None, "git_diff_sha256": None,
        "framework_version": "0.1.0", "framework_sha256": "1" * 64, "nexus_version": None,
        "dependencies": {}, "python": "3.12.0", "os": "Linux", "cpu_model": None, "cpu_count": None,
        "cpu_governor": None, "ram_bytes": None, "ram_available_bytes": None,
        "disk_free_bytes": None, "load_average": None, "network_interface": None,
        "background_load_note": None,
    }), encoding="utf-8")


class ValidationTests(unittest.TestCase):
    def test_load_campaign_reads_valid_runs(self):
        with TemporaryDirectory() as tmp:
            raw_root = Path(tmp)
            _write_run(raw_root, "c1", "THR-001", "r000-aaaa")
            _write_run(raw_root, "c1", "THR-001", "r001-bbbb", metrics={"time.wall_seconds": 2.0})
            report = validation.load_campaign(raw_root, "c1")
            self.assertEqual(report.n_total, 2)
            self.assertEqual(report.n_valid, 2)
            self.assertEqual(report.errors, [])

    def test_load_campaign_rejects_schema_violation(self):
        with TemporaryDirectory() as tmp:
            raw_root = Path(tmp)
            _write_run(raw_root, "c1", "THR-001", "r000-aaaa", status="NOT_A_REAL_STATUS")
            report = validation.load_campaign(raw_root, "c1")
            self.assertEqual(report.n_total, 1)
            self.assertEqual(report.n_valid, 0)
            self.assertEqual(len(report.errors), 1)

    def test_load_campaign_missing_campaign_is_reported_not_raised(self):
        with TemporaryDirectory() as tmp:
            report = validation.load_campaign(Path(tmp), "nope")
            self.assertEqual(report.n_total, 0)
            self.assertTrue(report.errors)

    def test_numeric_metric_values_skips_non_numeric_and_nan(self):
        with TemporaryDirectory() as tmp:
            raw_root = Path(tmp)
            _write_run(raw_root, "c1", "THR-001", "r000-a",
                      metrics={"output.packets": 10, "error.class": None, "ok": True})
            _write_run(raw_root, "c1", "THR-001", "r001-b",
                      metrics={"output.packets": float("nan")})
            report = validation.load_campaign(raw_root, "c1")
            values, run_ids, missing = validation.numeric_metric_values(report.runs, "output.packets")
            self.assertEqual(values, [10.0])
            self.assertEqual(missing, 1)
            ok_values, _, ok_missing = validation.numeric_metric_values(report.runs, "ok")
            self.assertEqual(ok_values, [])
            self.assertEqual(ok_missing, 2)


class AnalyzeEndToEndTests(unittest.TestCase):
    def test_process_campaign_never_overwrites_raw_and_produces_all_outputs(self):
        with TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            original_results = analyze.RESULTS
            analyze.RESULTS = tmp_path
            try:
                raw = tmp_path / "raw" / "c1"
                _write_run(tmp_path / "raw", "c1", "THR-001", "r000-a",
                          metrics={"output.packets": 10, "time.wall_seconds": 0.5})
                _write_run(tmp_path / "raw", "c1", "THR-001", "r001-b",
                          metrics={"output.packets": 10, "time.wall_seconds": 0.6})
                before = (raw / "THR-001" / "r000-a" / "result.json").read_text()
                result = analyze.process_campaign("c1")
                after = (raw / "THR-001" / "r000-a" / "result.json").read_text()
                self.assertEqual(before, after)  # dado bruto intocado
                out_dir = tmp_path / "processed" / "c1"
                for name in ("test_summary.csv", "distributions.csv", "anomalies.csv",
                            "aggregate_metrics.json", "dataset_manifest.json"):
                    self.assertTrue((out_dir / name).exists(), name)
                aggregate = json.loads((out_dir / "aggregate_metrics.json").read_text())
                self.assertEqual(aggregate["total_cases"], 400)
                self.assertGreaterEqual(aggregate["passed"], 1)
            finally:
                analyze.RESULTS = original_results

    def test_anomalies_flag_but_never_remove_outliers(self):
        with TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            raw = tmp_path / "raw"
            values_in = [10.0, 11.0, 12.0, 13.0, 14.0, 15.0, 16.0, 100.0]
            for index, value in enumerate(values_in):
                _write_run(raw, "c1", "THR-001", f"r{index:03d}-x",
                          metrics={"time.wall_seconds": value})
            report = validation.load_campaign(raw, "c1")
            anomalies = analyze.build_anomalies(report)
            self.assertEqual(len(anomalies), 1)
            self.assertEqual(anomalies[0]["value"], 100.0)
            values, _, _ = validation.numeric_metric_values(report.runs, "time.wall_seconds")
            self.assertEqual(len(values), len(values_in))  # nada foi descartado

    def test_write_reports_produces_the_three_markdown_files(self):
        with TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            original_results = analyze.RESULTS
            analyze.RESULTS = tmp_path
            try:
                _write_run(tmp_path / "raw", "c1", "THR-001", "r000-a",
                          metrics={"output.packets": 10, "time.wall_seconds": 0.5})
                result = analyze.process_campaign("c1")
                result["test_summary"] = analyze.build_test_summary(result["report"])
                analyze.write_reports("c1", result)
                out_dir = tmp_path / "reports" / "c1"
                for name in ("technical_report.md", "statistical_report.md", "limitations.md"):
                    text = (out_dir / name).read_text(encoding="utf-8")
                    self.assertIn("c1", text)
            finally:
                analyze.RESULTS = original_results


if __name__ == "__main__":
    unittest.main()
