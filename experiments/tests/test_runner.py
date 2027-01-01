"""Runner, coletor e classificação. Usam um worker falso quando o alvo é o runner."""

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

from experiments import environment, runner
from experiments.assertions import evaluate, status_of
from experiments.collector import sample_process
from experiments.registry import load_cases
from experiments.schema_validation import load_schema, validate_instance
from experiments.worker import percentiles, slope


def case(identifier="ROB-001", **changes):
    return {**next(c for c in load_cases() if c["id"] == identifier), **changes}


class ClassificationTests(unittest.TestCase):
    def test_missing_metric_is_never_a_pass(self):
        rows = evaluate([["output.packets", "==", 1]], {}, {})
        self.assertEqual(status_of(rows)[:2], ("ERROR", "harness_error"))

    def test_missing_ground_truth_is_never_a_pass(self):
        rows = evaluate([["output.packets", "==", "fixture.packets"]], {"output.packets": None}, {})
        self.assertEqual(status_of(rows)[0], "ERROR")

    def test_failed_assertion(self):
        rows = evaluate([["output.packets", "==", 2]], {"output.packets": 1}, {})
        self.assertEqual(status_of(rows)[:2], ("FAILED", "assertion_failed"))

    def test_percentiles_nearest_rank_and_slope(self):
        summary = percentiles([float(v) for v in range(100, 0, -1)])
        self.assertEqual((summary["p50"], summary["p90"], summary["p99"], summary["min"]),
                         (50, 90, 99, 1))
        self.assertAlmostEqual(summary["stdev"], 29.011491975882016)
        self.assertEqual(slope([(0, 1), (1, 3), (2, 5)]), 2)


class CollectorTests(unittest.TestCase):
    def test_samples_own_process_and_ignores_missing_one(self):
        metrics = {name: value for name, value, _ in sample_process(os.getpid())}
        self.assertGreater(metrics["process.rss"], 0)
        self.assertEqual(sample_process(2 ** 22 + 12345), [])


class RunnerTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.results = Path(folder.name)
        self.base = environment.snapshot()

    def execute(self, the_case, name="r1", capabilities=frozenset(), **options):
        ids = {"campaign_id": "c", "test_id": the_case["id"], "run_id": name}
        folder = self.results / "raw" / "c" / the_case["id"] / name
        result = runner.execute(the_case, folder, ids=ids, capabilities=set(capabilities),
                                cache=self.results / "fixtures", base=self.base, repetition=0,
                                order=0, **options)
        return result, folder

    def test_real_case_writes_valid_raw_records(self):
        result, folder = self.execute(case())
        self.assertEqual(result["status"], "PASSED", result["reason"])
        for name, schema in (("metadata.json", "run_metadata"), ("result.json", "result")):
            value = json.loads((folder / name).read_text())
            self.assertEqual(validate_instance(value, load_schema(schema)), [])
        for line in (folder / "samples.jsonl").read_text().splitlines():
            self.assertEqual(validate_instance(json.loads(line), load_schema("sample")), [])

    def test_raw_data_is_never_overwritten(self):
        self.execute(case())
        with self.assertRaises(FileExistsError):
            self.execute(case())

    def test_missing_capability_is_skipped_with_reason(self):
        result, _ = self.execute(case(requires=["numpy"]))
        self.assertEqual(result["status"], "SKIPPED")
        self.assertIn("numpy", result["reason"])

    def test_timeout_kills_the_worker(self):
        result, _ = self.execute(case(timeout_seconds=1), command=(
            sys.executable, "-c", "import time; time.sleep(30)"))
        self.assertEqual((result["status"], result["failure_class"]), ("TIMEOUT", "timeout"))

    def test_crashed_worker_is_an_error(self):
        result, _ = self.execute(case(), command=(sys.executable, "-c", "raise SystemExit(3)"))
        self.assertEqual((result["status"], result["failure_class"]), ("ERROR", "crash"))

    def test_resume_runs_only_what_is_missing(self):
        cases = [case("ROB-001"), case("ROB-002")]
        runner.run_campaign("c", cases, [("ROB-001", 0)], self.results, quiet=True)
        tally = runner.run_campaign("c", cases, [("ROB-001", 0), ("ROB-002", 0)], self.results,
                                    quiet=True)
        self.assertEqual(sum(tally.values()), 1)
        self.assertEqual(len(runner.finished(self.results / "raw" / "c")), 2)

    def test_order_is_randomised_and_reproducible(self):
        cases = load_cases()[:20]
        first = runner.plan(cases, 2, 7)
        self.assertEqual(first, runner.plan(cases, 2, 7))
        self.assertNotEqual([i for i, _ in first[:20]], [c["id"] for c in cases])
        self.assertEqual(len(set(first)), 40)


if __name__ == "__main__":
    unittest.main()
