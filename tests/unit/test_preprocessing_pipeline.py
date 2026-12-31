"""Pipeline: composição, preservação do original, rastreabilidade e persistência."""

import copy
import json
import math
import unittest

from preprocessing import BUILTIN, DEFAULT_SPECS, FieldKind, Pipeline, parse_schema
from preprocessing.errors import NotFittedError, PreprocessingError
from preprocessing.serialization import pipeline_json, strict_loads

RECORDS = [
    {"key": f"k{n}", "src_port": 1000 + n, "src_ip": "10.0.0.1", "bytes_total": value,
     "packet_count": n + 1, "secret": "não copiar"}
    for n, value in enumerate((0, 60, 1500, 4096, 10**6, 10**9))
]


def spec(*steps, fields=("bytes_total",), **extra):
    return {"id": "t", "schema": "traffic.flow/1",
            "groups": [{"fields": list(fields),
                        "steps": [{"algorithm": name} for name in steps]}], **extra}


class SchemaTests(unittest.TestCase):
    def test_only_numeric_fields_are_transformable(self):
        for name in ("src_ip", "src_port", "protocol", "first_seen", "incomplete_handshake", "key"):
            with self.assertRaisesRegex(PreprocessingError, "não recebe", msg=name):
                Pipeline(spec("log1p", fields=[name]))
        with self.assertRaisesRegex(PreprocessingError, "não existe"):
            Pipeline(spec("log1p", fields=["typo"]))

    def test_every_default_spec_is_valid(self):
        for value in DEFAULT_SPECS.values():
            Pipeline(value)

    def test_custom_schema_and_reserved_ids(self):
        schema = parse_schema({"id": "meu/1", "fields": {"eventos": "discrete"}})
        self.assertIs(schema.fields["eventos"], FieldKind.DISCRETE)
        with self.assertRaises(PreprocessingError):
            parse_schema({"id": "traffic.flow/1", "fields": {"src_port": "discrete"}})
        for bad in ("x/1", {"id": "a"}, {"id": "a", "fields": {"b": "kind?"}}, None):
            with self.assertRaises(PreprocessingError):
                parse_schema(bad)
        self.assertEqual(parse_schema(BUILTIN["traffic.flow/1"].to_dict()),
                         BUILTIN["traffic.flow/1"])


class SpecificationTests(unittest.TestCase):
    def test_invalid_specifications(self):
        base = spec("log1p")
        for change in ({"extra": 1}, {"id": ""}, {"version": 0}, {"on_invalid": "ignore"},
                       {"groups": []}, {"groups": [{"fields": [], "steps": []}]},
                       {"groups": base["groups"] * 2},
                       {"groups": [{"fields": ["bytes_total"], "steps": [{"name": "log1p"}]}]},
                       {"groups": [{"fields": ["bytes_total"],
                                    "steps": [{"algorithm": "os.system"}]}]},
                       {"groups": [{"fields": ["bytes_total"], "steps": [
                           {"algorithm": "log1p", "options": {"x": 1}}]}]}):
            with self.assertRaises(PreprocessingError, msg=change):
                Pipeline({**base, **change})


class TransformTests(unittest.TestCase):
    def test_originals_are_preserved_and_input_untouched(self):
        records = copy.deepcopy(RECORDS)
        pipeline = Pipeline(spec("log1p", "standard")).fit(records)
        results = list(pipeline.transform(records))
        self.assertEqual(records, RECORDS)
        for record, result in zip(RECORDS, results):
            self.assertEqual(result["original"]["bytes_total"], record["bytes_total"])
            self.assertEqual(result["original"]["src_port"], record["src_port"])
            self.assertNotIn("secret", result["original"])
            self.assertEqual(set(result["transformed"]), {"bytes_total"})

    def test_order_of_steps_matters_and_is_kept(self):
        records = [{"bytes_total": value} for value in (10, 20, 30)]
        pipeline = Pipeline(spec("log1p", "minmax")).fit(records)
        middle = math.log1p(20)
        expected = (middle - math.log1p(10)) / (math.log1p(30) - math.log1p(10))
        self.assertAlmostEqual(pipeline.transform_record(records[1])["transformed"]["bytes_total"],
                               expected, delta=1e-15)

    def test_groups_are_independent_per_field(self):
        pipeline = Pipeline({"id": "g", "schema": "traffic.flow/1", "groups": [
            {"fields": ["bytes_total"], "steps": [{"algorithm": "minmax"}]},
            {"fields": ["packet_count"], "steps": [{"algorithm": "robust"}]}]}).fit(RECORDS)
        document = pipeline.to_dict()["params"]
        self.assertEqual(document["bytes_total"][0]["params"]["max"], 1e9)
        self.assertEqual(document["packet_count"][0]["params"]["median"], 3.5)

    def test_inverse(self):
        for steps in (("log1p",), ("log1p", "standard"), ("log1p", "robust", "minmax")):
            pipeline = Pipeline(spec(*steps)).fit(RECORDS)
            for record in RECORDS:
                transformed = pipeline.transform_record(record)["transformed"]
                back = pipeline.inverse_record(transformed)["bytes_total"]
                self.assertTrue(math.isclose(back, record["bytes_total"], rel_tol=1e-9,
                                             abs_tol=1e-9), (steps, back))
        with self.assertRaises(PreprocessingError):
            pipeline.inverse_record({"src_port": 1.0})

    def test_missing_values(self):
        pipeline = Pipeline(spec("log1p", "standard")).fit([*RECORDS, {"bytes_total": None}, {}])
        self.assertEqual(pipeline.to_dict()["params"]["bytes_total"][1]["params"]["count"], 6)
        result = pipeline.transform_record({})
        self.assertEqual(result["transformed"], {"bytes_total": None})
        self.assertEqual(result["issues"], {"bytes_total": ["missing"]})

    def test_invalid_values_follow_the_policy(self):
        for bad in (-1, math.nan, math.inf, "7"):
            with self.assertRaisesRegex(PreprocessingError, "bytes_total"):
                Pipeline(spec("log1p")).fit([{"bytes_total": bad}])
            pipeline = Pipeline(spec("log1p", on_invalid="null")).fit([{"bytes_total": bad}])
            result = pipeline.transform_record({"bytes_total": bad})
            self.assertIsNone(result["transformed"]["bytes_total"])
            self.assertEqual(result["issues"], {"bytes_total": ["invalid"]})
            json.dumps(result, allow_nan=False)

    def test_field_without_any_value(self):
        with self.assertRaisesRegex(PreprocessingError, "bytes_total"):
            Pipeline(spec("standard")).fit([{}])

    def test_transform_is_lazy(self):
        pipeline = Pipeline(spec("log1p"))

        def endless():
            while True:
                yield {"bytes_total": 1}

        stream = pipeline.transform(endless())
        self.assertEqual(next(stream)["transformed"]["bytes_total"], math.log(2))

    def test_trace(self):
        pipeline = Pipeline(spec("log1p", "standard")).fit(RECORDS)
        trail = pipeline.trace(RECORDS[2], "bytes_total")
        self.assertEqual(trail["original"], 1500)
        self.assertEqual([step["algorithm"] for step in trail["steps"]], ["log1p", "standard"])
        self.assertEqual(trail["steps"][0]["output"], trail["steps"][1]["input"])
        self.assertEqual(trail["steps"][-1]["output"], trail["transformed"])
        self.assertEqual(trail["fingerprint"], pipeline.fingerprint())


class FittingTests(unittest.TestCase):
    def test_incremental_equals_batch(self):
        for scaler in ("standard", "robust", "minmax"):
            batch = Pipeline(spec("log1p", scaler)).fit(RECORDS)
            incremental = Pipeline(spec("log1p", scaler))
            for record in RECORDS:
                incremental.partial_fit(record)
            incremental.finalize()
            self.assertEqual(batch.fingerprint(), incremental.fingerprint(), scaler)

    def test_two_stateful_steps_need_a_reopenable_source(self):
        pipeline = Pipeline(spec("standard", "minmax"))
        with self.assertRaisesRegex(PreprocessingError, "passes"):
            pipeline.fit(iter(RECORDS))
        with self.assertRaisesRegex(PreprocessingError, "incremental"):
            pipeline.partial_fit(RECORDS[0])
        pipeline.fit(lambda: iter(RECORDS))
        output = [item["transformed"]["bytes_total"] for item in pipeline.transform(RECORDS)]
        self.assertAlmostEqual(min(output), 0.0)
        self.assertAlmostEqual(max(output), 1.0)

    def test_one_stateful_step_accepts_a_generator(self):
        Pipeline(spec("log1p", "standard")).fit(iter(RECORDS))

    def test_changing_data_between_passes_is_detected(self):
        passes = iter([RECORDS, RECORDS[:-1]])
        with self.assertRaisesRegex(PreprocessingError, "mudaram"):
            Pipeline(spec("standard", "minmax")).fit(lambda: next(passes))

    def test_fit_starts_from_scratch(self):
        pipeline = Pipeline(spec("standard")).fit(RECORDS)
        first = pipeline.fingerprint()
        self.assertEqual(pipeline.fit(RECORDS).fingerprint(), first)

    def test_reference_identifies_the_data(self):
        one = Pipeline(spec("standard")).fit(RECORDS, reference="a")
        two = Pipeline(spec("standard")).fit(RECORDS[::-1], reference="a")
        self.assertEqual(one.reference["records"], 6)
        self.assertNotEqual(one.reference["sha256"], two.reference["sha256"])


class PersistenceTests(unittest.TestCase):
    def fitted(self, *steps):
        return Pipeline(spec(*(steps or ("log1p", "robust")))).fit(RECORDS, reference="ref")

    def test_round_trip_reproduces_results_exactly(self):
        for steps in (("log1p",), ("standard",), ("log1p", "robust"), ("robust", "minmax")):
            original = self.fitted(*steps)
            loaded = Pipeline.from_dict(strict_loads(pipeline_json(original)))
            self.assertEqual(loaded.to_dict(), original.to_dict())
            self.assertEqual(list(loaded.transform(RECORDS)), list(original.transform(RECORDS)))

    def test_exports_no_raw_data(self):
        text = pipeline_json(self.fitted())
        for private in ("10.0.0.1", "não copiar", "k3"):
            self.assertNotIn(private, text)

    def test_loaded_standard_can_continue_and_robust_cannot(self):
        first = Pipeline(spec("standard")).fit(RECORDS[:3])
        resumed = Pipeline.from_dict(first.to_dict())
        for record in RECORDS[3:]:
            resumed.partial_fit(record)
        resumed.finalize()
        whole = Pipeline(spec("standard")).fit(RECORDS)
        self.assertEqual(resumed.to_dict()["params"], whole.to_dict()["params"])
        self.assertIsNone(resumed.reference["sha256"])
        robust = Pipeline.from_dict(Pipeline(spec("robust")).fit(RECORDS).to_dict())
        with self.assertRaisesRegex(PreprocessingError, "amostras"):
            robust.partial_fit(RECORDS[0])

    def test_tampering_is_rejected(self):
        document = self.fitted().to_dict()
        for path, value in ((("params", "bytes_total", 1, "params", "median"), 1.0),
                            (("params", "bytes_total", 1, "version"), 2),
                            (("params", "bytes_total", 1, "algorithm"), "standard"),
                            (("format_version",), 2), (("fingerprint",), "0" * 64),
                            (("reference", "records"), -1)):
            changed = copy.deepcopy(document)
            target = changed
            for key in path[:-1]:
                target = target[key]
            target[path[-1]] = value
            with self.assertRaises(PreprocessingError, msg=path):
                Pipeline.from_dict(changed)
        with self.assertRaises(PreprocessingError):
            Pipeline.from_dict({**document, "extra": 1})

    def test_unfitted_cannot_be_exported(self):
        with self.assertRaises(NotFittedError):
            Pipeline(spec("standard")).to_dict()

    def test_strict_json(self):
        for text in ('{"a": NaN}', '{"a": Infinity}', '{"a": 1e999}', '{"a": 1, "a": 2}', "{",
                     "[" * 100000):
            with self.assertRaises(PreprocessingError, msg=text[:20]):
                strict_loads(text)


if __name__ == "__main__":
    unittest.main()
