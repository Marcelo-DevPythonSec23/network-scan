"""Pré-processamento sobre métricas do motor de tráfego real e pela CLI."""

import contextlib
import csv
import io
import json
import math
import os
import tempfile
import unittest
from pathlib import Path

from CLI.commands.traffic import run_traffic
from CLI.parser import parse_args
from preprocessing import DEFAULT_SPECS, Pipeline
from preprocessing.errors import PreprocessingError
from preprocessing.records import (
    MAX_LINE_BYTES, flow_records, host_records, interval_records, jsonl_records, packet_records,
)
from preprocessing.schema import BUILTIN
from tests.tools.preprocessing_scenarios import SCENARIOS
from traffic.analysis import analyze_capture
from traffic.pcap import read_capture

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
APP = FIXTURES / "app_traffic.pcap"
METRICS = ("bytes_total", "packet_count", "duration_seconds", "bytes_per_second",
           "packets_per_second", "retransmissions")


def cli(*arguments):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = run_traffic(parse_args(["traffic", "preprocess", *map(str, arguments)]))
    return code, out.getvalue(), err.getvalue()


class ScenarioTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records = {name: list(flow_records(analyze_capture(build()).flows))
                       for name, build in SCENARIOS.items()}

    def test_every_scenario_and_scaler(self):
        for name, records in self.records.items():
            for scaler in ("standard", "robust", "minmax"):
                pipeline = Pipeline({"id": "s", "schema": "traffic.flow/1", "groups": [
                    {"fields": list(METRICS),
                     "steps": [{"algorithm": "log1p"}, {"algorithm": scaler}]}]}).fit(records)
                for record, result in zip(records, pipeline.transform(records)):
                    back = pipeline.inverse_record(result["transformed"])
                    for field in METRICS:
                        self.assertTrue(math.isfinite(result["transformed"][field]))
                        self.assertEqual(result["original"][field], record[field])
                        self.assertTrue(
                            math.isclose(back[field], record[field], rel_tol=1e-9, abs_tol=1e-9),
                            (name, scaler, field, back[field], record[field]))

    def test_scenarios_have_the_intended_shape(self):
        def values(name, field):
            return [record[field] for record in self.records[name]]

        self.assertGreater(min(values("high_volume", "bytes_total")),
                           max(values("low_volume", "bytes_total")))
        self.assertGreater(min(values("long_connections", "duration_seconds")),
                           max(values("short_connections", "duration_seconds")))
        self.assertEqual(len(set(values("constant_values", "bytes_total"))), 1)
        zeros = values("many_zeros", "retransmissions")
        self.assertGreater(zeros.count(0), len(zeros) * 0.75)
        self.assertGreater(max(zeros), 0)
        sizes = sorted(values("legitimate_outliers", "bytes_total"))
        self.assertGreater(sizes[-1], 50 * sizes[-2])

    def test_outlier_is_kept_not_removed(self):
        records = self.records["legitimate_outliers"]
        pipeline = Pipeline(DEFAULT_SPECS["flows"]).fit(records)
        results = list(pipeline.transform(records))
        self.assertEqual(len(results), len(records))
        top = max(range(len(records)), key=lambda i: records[i]["bytes_total"])
        self.assertEqual(max(range(len(results)),
                             key=lambda i: results[i]["transformed"]["bytes_total"]), top)

    def test_ranking_is_preserved(self):
        records = self.records["asymmetric"]
        pipeline = Pipeline(DEFAULT_SPECS["flows"]).fit(records)
        output = [item["transformed"]["bytes_total"] for item in pipeline.transform(records)]
        ranks = sorted(range(len(records)), key=lambda i: records[i]["bytes_total"])
        self.assertEqual([output[i] for i in ranks], sorted(output))


class AdapterTests(unittest.TestCase):
    def test_records_match_their_schema(self):
        capture = read_capture(str(APP))
        flows = analyze_capture(capture.packets, linktype=capture.linktype).flows
        for schema, records in (
                ("traffic.flow/1", flow_records(flows)),
                ("traffic.packet/1", packet_records(capture.packets)),
                ("traffic.host/1", host_records(flows)),
                ("traffic.interval/1", interval_records(capture.packets))):
            first = next(iter(records))
            self.assertEqual(set(first), set(BUILTIN[schema].fields), schema)

    def test_counts(self):
        capture = read_capture(str(APP))
        lengths = [record["length"] for record in packet_records(capture.packets)]
        self.assertEqual(lengths, [packet.original_len for packet in capture.packets])

    def test_zero_duration_flow_has_no_rate(self):
        packets = SCENARIOS["short_connections"]()[:1]
        record = next(flow_records(analyze_capture(packets).flows))
        self.assertIsNone(record["bytes_per_second"])
        self.assertIsNone(record["packets_per_second"])

    def test_jsonl(self):
        rows = list(jsonl_records(io.BytesIO(b'{"a": 1}\n\n{"a": NaN}\n')))
        self.assertEqual(rows[0], {"a": 1})
        self.assertTrue(math.isnan(rows[1]["a"]))
        for data in (b"[1]\n", b"{\n", b'{"a":1,"a":2}\n', b"x" * (MAX_LINE_BYTES + 2)):
            with self.assertRaises(PreprocessingError):
                list(jsonl_records(io.BytesIO(data)))


class CliTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.params = self.folder / "p.json"

    def test_consultation(self):
        code, out, _ = cli("algorithms", "--format", "json")
        self.assertEqual((code, [row["name"] for row in json.loads(out)]),
                         (0, ["log1p", "minmax", "robust", "standard"]))
        code, out, _ = cli("schemas")
        self.assertIn("src_port: identifier", out)
        code, out, _ = cli("spec", "--records", "packets")
        self.assertEqual(json.loads(out), DEFAULT_SPECS["packets"])

    def test_fit_show_transform_every_record_type(self):
        for kind in ("flows", "packets", "hosts", "intervals"):
            code, _, err = cli("fit", APP, "--records", kind, "--output", self.params,
                               "--overwrite")
            self.assertEqual(code, 0, err)
            self.assertEqual(os.stat(self.params).st_mode & 0o777, 0o600)
            code, out, _ = cli("show", self.params)
            self.assertIn("fingerprint", out)
            code, out, err = cli("transform", APP, "--records", kind, "--pipeline", self.params)
            self.assertEqual(code, 0, err)
            manifest, *rows = [json.loads(line) for line in out.splitlines()]
            self.assertEqual(manifest["type"], "manifest")
            self.assertEqual(manifest["origin"]["records"], kind)
            self.assertEqual(len(manifest["origin"]["sha256"]), 64)
            self.assertIn("parameters", manifest)
            self.assertEqual([row["record"] for row in rows], list(range(len(rows))))
            self.assertTrue(rows)

    def test_repeated_runs_are_identical(self):
        cli("fit", APP, "--output", self.params)
        first = cli("transform", APP, "--pipeline", self.params)[1].splitlines()[1:]
        second = cli("transform", APP, "--pipeline", self.params)[1].splitlines()[1:]
        self.assertEqual(first, second)

    def test_custom_spec_jsonl_and_safe_csv(self):
        spec = self.folder / "spec.json"
        spec.write_text(json.dumps({
            "id": "eventos", "schema": {"id": "e/1", "fields": {"n": "discrete"}},
            "groups": [{"fields": ["n"], "steps": [{"algorithm": "minmax"},
                                                   {"algorithm": "standard"}]}]}))
        data = self.folder / "d.jsonl"
        data.write_text('{"n": 1}\n{"n": 5}\n{"n": null}\n')
        code, _, err = cli("fit", data, "--records", "jsonl", "--spec", spec,
                           "--output", self.params)
        self.assertEqual(code, 0, err)
        code, out, _ = cli("transform", data, "--records", "jsonl", "--pipeline", self.params,
                           "--format", "csv")
        rows = list(csv.DictReader(io.StringIO(out)))
        self.assertEqual([row["n"] for row in rows], ["1", "5", ""])
        self.assertEqual([row["n_transformed"] for row in rows], ["-1.0", "1.0", ""])
        self.assertEqual(rows[2]["issues"], "n=missing")
        data.write_text('{"n": "=cmd()"}\n')
        document = json.loads(self.params.read_text())
        self.assertEqual(document["on_invalid"], "error")
        code, _, err = cli("transform", data, "--records", "jsonl", "--pipeline", self.params,
                           "--format", "csv")
        self.assertEqual(code, 2)
        self.assertNotIn("=cmd()", err)

    def test_errors_leave_no_partial_output(self):
        cli("fit", APP, "--records", "packets", "--output", self.params)
        output = self.folder / "out.jsonl"
        broken = self.folder / "broken.pcap"
        broken.write_bytes(b"not a capture")
        code, _, err = cli("transform", broken, "--records", "packets", "--pipeline", self.params,
                           "--output", output)
        self.assertEqual(code, 2)
        self.assertTrue(err.startswith("error:"))
        self.assertEqual(sorted(os.listdir(self.folder)), ["broken.pcap", "p.json"])

    def test_refuses_to_overwrite(self):
        self.params.write_text("keep")
        code, _, err = cli("fit", APP, "--output", self.params)
        self.assertEqual(code, 2)
        self.assertIn("--overwrite", err)
        self.assertEqual(self.params.read_text(), "keep")

    def test_never_overwrites_its_input(self):
        data = self.folder / "capture.pcap"
        data.write_bytes(APP.read_bytes())
        cli("fit", data, "--output", self.params)
        for arguments in (("fit", data, "--output", data),
                          ("transform", data, "--pipeline", self.params, "--output", data),
                          ("transform", data, "--pipeline", self.params, "--output", self.params)):
            code, _, err = cli(*arguments, "--overwrite")
            self.assertEqual(code, 2, arguments)
            self.assertIn("entrada", err)
        self.assertEqual(data.read_bytes(), APP.read_bytes())

    def test_usage_errors(self):
        for arguments in ((), ("fit", APP, "--records", "jsonl"),
                          ("fit", self.folder / "missing.pcap"),
                          ("show", self.folder / "missing.json")):
            code, _, err = cli(*arguments)
            self.assertEqual(code, 2, arguments)
            self.assertIn("error:", err)


if __name__ == "__main__":
    unittest.main()
