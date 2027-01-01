"""Casos cujo executor é definido pelo gerador: diagnóstico, falhas e valores."""

from __future__ import annotations

import hashlib
import io
import json
import math
import os
import threading
from pathlib import Path

from experiments import executors as ex
from experiments import fixtures as fx
from experiments.plan import Plan
from preprocessing.base import create
from preprocessing.errors import PreprocessingError
from preprocessing.pipeline import Pipeline
from preprocessing.records import jsonl_records
from preprocessing.serialization import load_pipeline, pipeline_json, strict_loads
from traffic.analysis import analyze_capture
from traffic.config import TrafficConfig, load_config, parse_config
from traffic.dissect import DissectionEngine
from traffic.dissect.engine import default_registry
from traffic.pcap import read_capture
from traffic.pipeline import RotatingOutput


def run_dir() -> Path:
    return Path(os.environ["EXPERIMENT_RUN_DIR"])


def rule_scenario(case, folder, truth):
    rule = case["input"]["params"]["rule"]
    positive = read_capture(str(folder / "positive.pcap")).packets
    negative = read_capture(str(folder / "negative.pcap")).packets

    def run():
        return analyze_capture(positive).findings, analyze_capture(negative).findings

    def observe(found):
        hits = [f for f in found[0] if f.rule.id == rule]
        return {"diagnostic.detected_positive": bool(hits),
                "diagnostic.fired_negative": any(f.rule.id == rule for f in found[1]),
                "diagnostic.evidence_complete": bool(hits) and all(f.packets and f.evidence for f in hits),
                "diagnostic.positive_rules": sorted({f.rule.id for f in found[0]}),
                "diagnostic.negative_rules": sorted({f.rule.id for f in found[1]})}
    return Plan(run, observe)


def fault_input(case, folder, truth):
    fault = case["input"]["params"]["fault"]
    if fault.startswith("config_"):
        return Plan(lambda: load_config(str(folder / "config.json")))
    if fault.startswith("spec_"):
        spec = json.loads((folder / "spec.json").read_text())
        return Plan(lambda: Pipeline(spec))
    if fault.startswith("params_"):
        return Plan(lambda: load_pipeline(str(folder / "pipeline.json")))
    if fault.startswith("plugin_"):
        # cópia: o modo do arquivo faz parte do defeito e não pode depender do cache
        target = run_dir() / "plugin.py"
        target.write_bytes((folder / "plugin.py").read_bytes())
        os.chmod(target, 0o666 if fault == "plugin_world_writable" else 0o600)
        return Plan(lambda: default_registry().load_plugin(str(target)), repeatable=False)
    if fault == "jsonl_invalid_line":
        return Plan(lambda: list(jsonl_records(io.BytesIO((folder / "records.jsonl").read_bytes()))))
    if fault == "dissector_raises":
        packets = read_capture(str(folder / "capture.pcap")).packets
        registry = default_registry()

        def broken(data, context):
            raise RuntimeError("falha proposital")
        registry.get("dns").dissect = broken
        engine = DissectionEngine(registry)
        return Plan(lambda: [engine.dissect(p) for p in packets],
                    lambda r: {"error.message": " | ".join(e for p in r for layer in p.layers
                                                           for e in layer.errors)})
    return Plan(lambda: read_capture(str(folder / "capture.bin")),
                lambda c: {"error.message": " | ".join(c.warnings)})


def broken_capture(case, folder, truth):
    path = folder / "capture.bin"
    return Plan(lambda: read_capture(str(path)),
                lambda c: {"output.packets": c.packet_count, "output.warnings": len(c.warnings)})


def broken_packet(case, folder, truth):
    capture = read_capture(str(folder / "capture.pcap"))
    return Plan(lambda: analyze_capture(capture.packets, linktype=capture.linktype), ex.analysis_outputs)


class _Failing:
    """Origem que levanta após ``limit`` pacotes."""

    def __init__(self, source, limit):
        self._source, self._limit = source, limit
        self.live, self.linktype = False, source.linktype

    def packets(self):
        for number, packet in enumerate(self._source.packets()):
            if number == self._limit:
                raise RuntimeError("falha proposital na origem")
            yield packet

    def counters(self):
        return {}

    def metadata(self):
        return self._source.metadata()


class _BrokenOutput(RotatingOutput):
    def write(self, packet):
        if packet.index == 3:
            raise OSError("erro de E/S proposital")
        super().write(packet)


def sentinel() -> tuple[Path, str]:
    path = run_dir() / "sentinel.pcap"
    path.write_bytes(b"conteudo preexistente")
    return path, hashlib.sha256(path.read_bytes()).hexdigest()


def environment_fault(case, folder, truth):
    fault, operation = case["input"]["params"]["fault"], case["operation"]
    mem = case["category"] == "MEM"
    capture = run_dir() / "input.pcap"
    fx.write_pcap(capture, fx.bulk_packets(1, 2000, 200))

    def raises(function):
        return Plan(function)

    def config(value):
        return raises(lambda: parse_config(value))

    def jsonl(data):
        return raises(lambda: list(jsonl_records(io.BytesIO(data))))

    if fault == "invalid_json_config":
        (run_dir() / "bad.json").write_text("{ não é json")
        return raises(lambda: load_config(str(run_dir() / "bad.json")))
    if fault == "missing_config_file":
        return raises(lambda: load_config(str(run_dir() / "ausente.json")))
    if fault == "nan_threshold":
        return config({"diagnostics": {"thresholds": {"dns_slow": float("nan")}}})
    if fault == "negative_threshold":
        return config({"diagnostics": {"thresholds": {"dns_slow": -1}}})
    if fault == "zero_queue":
        return config({"pipeline": {"queue_packets": 0}})
    if fault == "huge_jsonl_line":
        return jsonl(b'{"a": "' + b"x" * (1 << 20) + b'"}\n')
    if fault == "duplicate_json_keys":
        return jsonl(b'{"a": 1, "a": 2}\n')
    if fault == "deeply_nested_json":
        return jsonl(b'{"a": ' + b"[" * 400_000 + b"]" * 400_000 + b"}\n")
    if fault == "csv_formula_injection":
        from reporting.csv_safe import csv_text
        values = ["=1+1", "+2", "-3", "@x", "\tx", "  =y", "normal", -5]
        expected = ["'=1+1", "'+2", "'-3", "'@x", "'\tx", "'  =y", "normal", "-5"]

        def check(text):
            import csv
            rows = list(csv.reader(io.StringIO(text)))[1:]
            return {"output.matches_expected": [r[0] for r in rows] == expected}
        return Plan(lambda: csv_text(("v",), [(v,) for v in values]), check)
    if fault == "repeated_malformed":
        bad = fx.ethernet(0x0800, b"\x44" + b"\0" * 30)
        fx.write_pcap(capture, ((1000 + i * 1e-5, bad) for i in range(100_000)))
        packets = read_capture(str(capture)).packets
        return Plan(lambda: analyze_capture(packets), ex.analysis_outputs)
    if fault == "warning_flood":
        with open(capture, "wb") as handle:
            handle.write(fx.pcap_header())
            for i in range(5000):
                handle.write(fx.record(b"x" * 60, 1000 + i, original=1))
        return Plan(lambda: read_capture(str(capture)),
                    lambda c: {"output.warnings": len(c.warnings), "output.packets": c.packet_count})
    if fault == "unreadable_file":
        os.chmod(capture, 0)
        return Plan(lambda: read_capture(str(capture)))
    if fault == "truncated_capture":
        capture.write_bytes(capture.read_bytes()[:-7])
        return Plan(lambda: read_capture(str(capture)), lambda c: {"output.warnings": len(c.warnings)})
    if fault == "plugin_raises":
        plugin = run_dir() / "plugin.py"
        plugin.write_text("def register(registry):\n    raise RuntimeError('proposital')\n")
        os.chmod(plugin, 0o600)
        from traffic.dissect import PluginError
        return Plan(lambda: default_registry().load_plugin(str(plugin)), catches=(PluginError,) if mem else ())
    if fault == "existing_output":
        path, digest = sentinel()
        from traffic.writer import open_exclusive
        return Plan(lambda: open_exclusive(str(path)),
                    lambda _: {}, repeatable=False,
                    units={"sentinel": (path, digest)})
    if fault == "max_flows_overflow":
        fx.write_pcap(capture, fx.udp_rows(1000, 10, 1000))
        settings = TrafficConfig()
        settings.pipeline.max_flows = 10
        return Plan(lambda: ex.run_pipeline(capture, settings), ex.pipeline_outputs)
    if fault == "stop_midway":
        seen = []

        def stop(pipeline):
            seen.append(1)
            if len(seen) == 100:
                pipeline.stop()
        settings = TrafficConfig()
        settings.pipeline.queue_packets = 10
        return Plan(lambda: ex.run_pipeline(capture, settings, on_feed=stop), ex.pipeline_outputs,
                    repeatable=False)
    if fault == "source_raises_midway":
        return Plan(lambda: ex.run_pipeline(capture, TrafficConfig(),
                                            wrap_source=lambda s: _Failing(s, 500)), ex.pipeline_outputs)
    if fault == "output_write_oserror":
        path, digest = sentinel()
        target = run_dir() / "out.pcap"
        before = threading.active_count()

        def run():
            try:
                ex.run_pipeline(capture, TrafficConfig(),
                                output=lambda source: _BrokenOutput(str(target), "pcap", source))
            finally:
                plan.units["leaked"] = threading.active_count() - before
        plan = Plan(run, repeatable=False, units={"sentinel": (path, digest)})
        return plan
    raise KeyError(f"falha sem executor: {fault} ({operation})")


# -- valores calculados à parte ------------------------------------------------------

def close(a, b, rel=1e-9, abs_=1e-12):
    return math.isclose(a, b, rel_tol=rel, abs_tol=abs_)


def _fit(name, data, **options):
    scaler = create(name, options or None)
    scaler.fit(data)
    return scaler


def _matches(case_name: str):
    """Função que devolve True quando o resultado bate com o cálculo manual."""
    def zeros():
        return (create("log1p").transform(0) == 0
                and all(_fit(n, [0, 0, 0]).transform(0) == 0 for n in ("standard", "robust", "minmax")))

    def large():
        data = [1e15, 2e15, 3e15]
        s = _fit("standard", data)
        return all(close(s.inverse(s.transform(v)), v) for v in data) \
            and close(create("log1p").inverse(create("log1p").transform(1e15)), 1e15)

    def tiny():
        log = create("log1p")
        return close(log.transform(1e-12), 1e-12 - 5e-25, rel=1e-12, abs_=0) \
            and close(log.inverse(log.transform(1e-12)), 1e-12, abs_=0)

    def negative():
        data = [-3, -1, 1, 3]  # média 0, desvio populacional √5, mediana 0, q1 -1.5, q3 1.5
        return close(_fit("standard", data).transform(3), 3 / math.sqrt(5)) \
            and close(_fit("robust", data).transform(3), 1.0) \
            and close(_fit("minmax", data).transform(-1), 1 / 3)

    def constant(name):
        def check():
            s = _fit(name, [7, 7, 7])
            p = s.params()
            return s.transform(7) == 0 and p["constant"] is True and p.get("scale", 1.0) == 1.0
        return check

    def outlier_robust():
        p = _fit("robust", [1, 2, 3, 4, 1e9]).params()
        return (p["q1"], p["median"], p["q3"]) == (2, 3, 4)

    def minmax(policy, value, flags):
        def check():
            out, notes = _fit("minmax", [0, 10], out_of_range=policy).apply(20)
            return out == value and set(notes) == flags
        return check

    def ddof1():
        return close(_fit("standard", [1, 2, 3], ddof=1).transform(3), 1.0)

    def missing():
        spec, records = ex.pipeline_inputs({"records": 10, "fields": 2, "chain": "standard"})
        row = Pipeline(spec).fit(records).transform_record({"f0": 1.0})
        return row["transformed"]["f1"] is None and row["issues"] == {"f1": ["missing"]}

    def invalid_null():
        spec, records = ex.pipeline_inputs({"records": 10, "fields": 1, "chain": "log1p"})
        row = Pipeline({**spec, "on_invalid": "null"}).fit(records).transform_record({"f0": -1})
        return row["transformed"]["f0"] is None and row["issues"] == {"f0": ["invalid"]}

    def fitted(chain="log1p,standard", data=None):
        spec, records = ex.pipeline_inputs({"records": 101, "fields": 1, "chain": chain})
        return spec, records, Pipeline(spec).fit(data or records)

    def roundtrip():
        _, records, p = fitted("log1p,robust")
        q = Pipeline.from_dict(strict_loads(pipeline_json(p)))
        return q.fingerprint() == p.fingerprint() and list(q.transform(records)) == list(p.transform(records))

    def standard_reload():
        spec, records, whole = fitted("standard")
        half = Pipeline(spec).fit(records[:50])
        again = Pipeline.from_dict(strict_loads(pipeline_json(half)))
        for row in records[50:]:
            again.partial_fit(row)
        again.finalize()
        a, b = (p.transform_record(records[3])["transformed"]["f0"] for p in (whole, again))
        return close(a, b)

    def same_fingerprint():
        return fitted()[2].fingerprint() == fitted()[2].fingerprint()

    def changed():
        _, records, p = fitted()
        return fitted(data=records[:-1])[2].fingerprint() != p.fingerprint()

    def permuted():
        _, records, p = fitted("robust")
        q = fitted("robust", records[::-1])[2]
        return p.to_dict()["params"] == q.to_dict()["params"]

    return {"zeros": zeros, "large_1e15": large, "tiny_1e-12": tiny, "negative_standard": negative,
            "constant_standard": constant("standard"), "constant_robust": constant("robust"),
            "constant_minmax": constant("minmax"), "outlier_robust": outlier_robust,
            "outlier_minmax_keep": minmax("keep", 2.0, {"out_of_range"}),
            "outlier_minmax_clip": minmax("clip", 1.0, {"out_of_range", "clipped"}),
            "sample_ddof1": ddof1, "missing_value": missing, "invalid_null_policy": invalid_null,
            "roundtrip_json": roundtrip, "standard_reload_partial_fit": standard_reload,
            "same_reference_same_fingerprint": same_fingerprint, "changed_reference": changed,
            "permuted_reference_robust": permuted}[case_name]


def _rejects(case_name: str):
    """Função que deve levantar ``PreprocessingError``."""
    def field(name, schema="traffic.flow/1"):
        return lambda: Pipeline({"id": "x", "schema": schema,
                                 "groups": [{"fields": [name], "steps": [{"algorithm": "standard"}]}]})

    def transform(value):
        return lambda: _fit("standard", [1, 2, 3]).transform(value)

    def reload_robust():
        spec, records = ex.pipeline_inputs({"records": 10, "fields": 1, "chain": "robust"})
        p = Pipeline.from_dict(strict_loads(pipeline_json(Pipeline(spec).fit(records))))
        p.partial_fit(records[0])

    return {
        "negative_log1p": lambda: create("log1p").transform(-1),
        "outlier_minmax_error": lambda: _fit("minmax", [0, 10], out_of_range="error").transform(20),
        "underflow_variance": lambda: _fit("standard", [0.0, 1e-200]),
        "overflow_extremes": lambda: _fit("standard", [1e308, -1e308]),
        "nan_input": transform(float("nan")), "inf_input": transform(float("inf")),
        "bool_input": transform(True), "string_input": transform("1"),
        "int_beyond_2_53": transform(2 ** 53 + 1),
        "reject_ip": field("src_ip"), "reject_port": field("src_port"),
        "reject_flag": field("incomplete_handshake"), "reject_timestamp": field("first_seen"),
        "reject_category": field("protocol"),
        "reject_structural": field("bucket_seconds", "traffic.interval/1"),
        "reject_builtin_redefinition": field("src_ip", {"id": "traffic.flow/1",
                                                        "fields": {"src_ip": "continuous"}}),
        "json_nan_constant": lambda: strict_loads('{"a": NaN}'),
        "oversized_document": lambda: _oversized(),
        "robust_reload_partial_fit": reload_robust,
        "max_samples_exceeded": lambda: _fit("robust", range(11), max_samples=10),
    }.get(case_name)


def _oversized():
    path = run_dir() / "big.json"
    path.write_text(" " * (4 * 1024 * 1024 + 1))
    return load_pipeline(str(path))


def values(case, folder, truth):
    name = case["input"]["params"]["case"]
    if rejects := _rejects(name):
        return Plan(rejects, repeatable=False)
    return Plan(_matches(name), lambda ok: {"output.matches_expected": bool(ok)})


BY_FIXTURE = {"rule_scenario": rule_scenario, "fault_input": fault_input,
              "broken_capture": broken_capture, "broken_packet": broken_packet,
              "environment_fault": environment_fault, "values": values}


# -- critérios que exigem uma segunda passada ---------------------------------------

def reference_check(case) -> bool:
    """Compara a saída do pipeline com NumPy e scikit-learn."""
    import numpy as np
    from sklearn.preprocessing import MinMaxScaler, RobustScaler, StandardScaler

    params = case["input"]["params"]
    condition = case["independent"]["condition"]
    distribution = condition if condition in ("uniform", "lognormal") else "lognormal"
    spec, records = ex.pipeline_inputs(params, distribution)
    ours = np.array([list(r["transformed"].values())
                     for r in Pipeline(spec).fit(records).transform(records)])
    data = np.array([list(r.values()) for r in records])
    for name in params["chain"].split(","):
        if name == "log1p":
            data = np.log1p(data)
        else:
            data = {"standard": StandardScaler, "robust": RobustScaler,
                    "minmax": MinMaxScaler}[name]().fit_transform(data)
    return bool(np.allclose(ours, data, rtol=1e-12, atol=1e-12))


def preservation_check(case) -> dict:
    spec, records = ex.pipeline_inputs(case["input"]["params"])
    records = [dict(r, extra="intocado") for r in records]
    before = json.dumps(records)
    rows = list(Pipeline(spec).fit(records).transform(records))
    names = set(spec["schema"]["fields"])
    return {"output.input_unchanged": json.dumps(records) == before,
            "output.fields_unchanged": all(
                set(row["transformed"]) == names and "extra" not in row["original"]
                and row["original"] == {k: record[k] for k in names}
                for row, record in zip(rows, records))}
