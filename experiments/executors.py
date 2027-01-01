"""Liga cada operação do vocabulário ao código real do NEXUS."""

from __future__ import annotations

import hashlib
import io
import json
import os
import subprocess
import sys
import threading
from pathlib import Path

from experiments.plan import Plan
from preprocessing.base import create
from preprocessing.pipeline import Pipeline
from preprocessing.records import jsonl_records
from preprocessing.serialization import load_pipeline, write_pipeline
from traffic.analysis import TrafficAnalyzer, analyze_capture
from traffic.config import TrafficConfig, load_config
from traffic.diagnostics import Diagnostics
from traffic.dissect import DissectionEngine
from traffic.flows import aggregate_flows, build_flows
from traffic.pcap import CaptureReader, read_capture
from traffic.pipeline import CapturePipeline, FileSource, RotatingOutput
from traffic.reassembly import TcpReassembler, reassemble_tcp
from traffic.segments import iter_tcp_segments
from traffic.writer import make_writer, open_exclusive

REPO = Path(__file__).resolve().parents[1]


def sha(value: object) -> str:
    return hashlib.sha256(repr(value).encode()).hexdigest()


def analysis_outputs(result) -> dict:
    counters, extraction = result.counters, result.extraction
    return {"output.packets": counters.get("packets", 0), "output.tcp_segments": extraction.tcp_segments,
            "output.flows": len(result.flows), "output.findings": len(result.findings),
            "output.malformed": extraction.malformed,
            "output.dns_transactions": counters.get("dns_transactions", 0),
            "output.http_transactions": len(result.http), "output.tls_sessions": len(result.tls)}


def analysis_digest(result) -> str:
    return sha(([flow.to_dict() for flow in result.flows],
                [finding.to_dict() for finding in result.findings], result.counters))


def capture_path(case, folder: Path) -> Path:
    return folder / "capture.pcap"


def units_of(path: Path, truth: dict) -> dict:
    return {"packets": truth.get("packets"), "bytes": path.stat().st_size}


# -- preparação de registros e pipelines (semente fixa) -------------------------

def numbers(count: int, distribution: str, seed: int = 20261231) -> list[float]:
    import random

    rng = random.Random(seed)
    if distribution == "uniform":
        return [rng.uniform(0, 1000) for _ in range(count)]
    return [rng.lognormvariate(6, 1.5) for _ in range(count)]


def pipeline_inputs(params: dict, distribution: str = "lognormal") -> tuple[dict, list[dict]]:
    names = [f"f{i}" for i in range(params["fields"])]
    steps = [{"algorithm": name} for name in params["chain"].split(",")]
    spec = {"id": "exp", "schema": {"id": "exp/1", "fields": dict.fromkeys(names, "continuous")},
            "groups": [{"fields": names, "steps": steps}]}
    base = numbers(params["records"], distribution)
    return spec, [{name: value + i for i, name in enumerate(names)} for value in base]


# -- relatórios -------------------------------------------------------------------

def report_parts(findings: int, flows: int) -> dict:
    finding = {"severity": "low", "category": "tcp", "title": "t", "flow": "a -> b",
               "evidence": {"packet_index": 1}, "description": "=descrição"}
    flow = {"key": "a -> b", "packet_count": 3, "bytes_total": 100, "retransmissions": 0,
            "tcp_rst": 0, "packet_indexes": [1, 2, 3]}
    return {"file_path": "x.pcap", "capture_format": "pcap",
            "summary": {"total_packets": flows, "total_bytes": flows},
            "flows": [dict(flow, key=f"f{i}") for i in range(flows)],
            "findings": [dict(finding) for _ in range(findings)], "timeline": []}


# -- executores por operação ------------------------------------------------------

def pcap_read(case, folder, truth):
    path = capture_path(case, folder)
    return Plan(lambda: read_capture(str(path)),
                lambda c: {"output.packets": c.packet_count, "output.warnings": len(c.warnings)},
                lambda c: sha([(p.index, p.data) for p in c.packets]), units=units_of(path, truth))


def pcap_stream(case, folder, truth):
    path = capture_path(case, folder)

    def run():
        with open(path, "rb") as handle:
            digest, count = hashlib.sha256(), 0
            for packet in CaptureReader(handle):
                digest.update(packet.data)
                count += 1
        return count, digest.hexdigest()
    return Plan(run, lambda r: {"output.packets": r[0]}, lambda r: r[1], units=units_of(path, truth))


def segments_extract(case, folder, truth):
    path = capture_path(case, folder)
    packets = read_capture(str(path)).packets
    native = case["independent"].get("path") == "hybrid"

    def run():
        return [s.as_tuple() for s in iter_tcp_segments(packets, use_native=native)]
    return Plan(run, lambda r: {"output.tcp_segments": len(r), "output.packets": len(packets)}, sha,
                units=units_of(path, truth))


def native_batch(case, folder, truth):
    from traffic.native_fast import parse_tcp_batch

    path = capture_path(case, folder)
    frames = [p.data for p in read_capture(str(path)).packets]
    size = case["independent"]["batch_size"]

    def run():
        out = []
        for start in range(0, len(frames), size):
            out += parse_tcp_batch(frames[start:start + size])
        return out
    return Plan(run, lambda r: {"output.packets": len(r)}, sha, units=units_of(path, truth))


def reassembly_run(case, folder, truth):
    path = capture_path(case, folder)
    packets = read_capture(str(path)).packets
    return Plan(lambda: reassemble_tcp(packets),
                lambda r: {"output.tcp_segments": r.stats.tcp_segments, "output.flows": len(r.streams)},
                lambda r: sha([(s.key, s.state, s.event_counts()) for s in r.streams]),
                units=units_of(path, truth))


def reassembly_feed(case, folder, truth):
    path = capture_path(case, folder)
    segments = list(iter_tcp_segments(read_capture(str(path)).packets))
    reassembler = TcpReassembler()
    return Plan(lambda: None, events=(segments, reassembler.feed), units=units_of(path, truth))


def flows_build(case, folder, truth):
    path = capture_path(case, folder)
    packets = list(read_capture(str(path)).packets)
    return Plan(lambda: build_flows(packets),
                lambda r: {"output.flows": len(r), "output.packets": sum(f.packet_count for f in r)},
                lambda r: sha([f.to_dict() for f in r]), units=units_of(path, truth))


def flows_aggregate(case, folder, truth):
    path = capture_path(case, folder)
    flows = build_flows(list(read_capture(str(path)).packets))
    by = case["independent"]["group_by"]
    return Plan(lambda: aggregate_flows(flows, by), lambda r: {"output.records": len(r)}, sha,
                units={"records": len(flows)})


def dissect_packets(case, folder, truth):
    path = capture_path(case, folder)
    packets = read_capture(str(path)).packets
    engine = DissectionEngine()
    return Plan(lambda: [engine.dissect(p).protocols for p in packets],
                lambda r: {"output.packets": len(r)}, sha, events=(list(packets), engine.dissect),
                units=units_of(path, truth))


def dissect_stream(case, folder, truth):
    path = capture_path(case, folder)
    streams = reassemble_tcp(read_capture(str(path)).packets).streams
    engine = DissectionEngine()
    return Plan(lambda: None, events=(streams, engine.dissect_stream), units=units_of(path, truth))


def analyze(case, folder, truth):
    path = capture_path(case, folder)
    packets = read_capture(str(path)).packets
    return Plan(lambda: analyze_capture(packets), analysis_outputs, analysis_digest,
                units=units_of(path, truth))


def analyze_incremental(case, folder, truth):
    path = capture_path(case, folder)
    packets = read_capture(str(path)).packets
    expire = case["independent"].get("retention") == "expire"

    def run():
        analyzer = TrafficAnalyzer(retain=not expire)
        for number, packet in enumerate(packets):
            analyzer.feed(packet)
            if expire and number % 1000 == 999:
                analyzer.expire()
        return analyzer.finish()
    analyzer = TrafficAnalyzer()
    return Plan(run, analysis_outputs, analysis_digest, events=(list(packets), analyzer.feed),
                units=units_of(path, truth))


def diagnostics_evaluate(case, folder, truth):
    path = capture_path(case, folder)
    result = analyze_capture(read_capture(str(path)).packets)
    pairs = [(s, result.applications[s.stream_id]) for s in result.streams]

    def run():
        diagnostics = Diagnostics()
        for stream, application in pairs:
            diagnostics.stream(stream, application)
        return diagnostics.findings()
    single = Diagnostics()
    return Plan(run, lambda r: {"output.findings": len(r)}, lambda r: sha([f.to_dict() for f in r]),
                events=(pairs, lambda pair: single.stream(*pair)), units={"records": len(pairs)})


def report_build(case, folder, truth):
    from reporting.report import build_traffic_report

    parts = report_parts(**case["input"]["params"])
    return Plan(lambda: build_traffic_report(**parts), lambda r: {"output.records": len(r["findings"])},
                sha, units={"records": len(parts["flows"]) + len(parts["findings"])})


def report_render(case, folder, truth):
    from reporting.report import build_traffic_report, generate_traffic_report

    report = build_traffic_report(**report_parts(**case["input"]["params"]))
    fmt = case["independent"].get("output_format", "json")
    return Plan(lambda: generate_traffic_report(report, output_format=fmt), lambda r: {}, sha,
                units={"records": len(report["flows"]) + len(report["findings"]), "bytes": None})


def csv_render(case, folder, truth):
    from reporting.csv_safe import csv_text

    count = case["input"]["params"]["findings"]
    table = [("=1+1", "texto", i, None, True) for i in range(count)]
    return Plan(lambda: csv_text("abcde", table), lambda r: {}, sha, units={"records": count})


def capture_write(case, folder, truth):
    path = capture_path(case, folder)
    packets = read_capture(str(path)).packets
    fmt = case["independent"]["write_format"]
    target = Path(os.environ["EXPERIMENT_RUN_DIR"]) / "written.cap"

    def run():
        with open_exclusive(str(target), overwrite=True) as handle:
            writer = make_writer(handle, fmt)
            for packet in packets:
                writer.write(packet)
            writer.close()
        return target

    stream = io.BytesIO()
    writer = make_writer(stream, fmt)
    return Plan(run, lambda p: {"output.packets": read_capture(str(p)).packet_count},
                lambda p: hashlib.sha256(p.read_bytes()).hexdigest(),
                events=(list(packets), writer.write), units=units_of(path, truth))


def run_pipeline(path: Path, config: TrafficConfig, *, wrap_source=None, on_feed=None, output=None):
    """Executa o pipeline em replay e devolve ``(relatório, threads sobrando)``."""
    before = threading.active_count()
    with open(path, "rb") as handle:
        source = FileSource(CaptureReader(handle))
        if wrap_source:
            source = wrap_source(source)
        pipeline = CapturePipeline(source, lambda event: None, config=config,
                                   output=output(source) if output else None)
        if on_feed:
            feed = pipeline._analyzer.feed  # instrumentação só no harness

            def wrapped(packet):
                feed(packet)
                on_feed(pipeline)
            pipeline._analyzer.feed = wrapped
        report = pipeline.run()
    return report, threading.active_count() - before


def pipeline_outputs(outcome) -> dict:
    report, leaked = outcome
    stats = report.statistics
    return {"live.captured": stats["captured_packets"], "live.analyzed": stats["analyzed_packets"],
            "live.dropped_queue": stats["loss"]["queue"],
            "live.unaccounted": stats["captured_packets"] - stats["analyzed_packets"] - stats["loss"]["queue"],
            "live.queue_high_water": stats["queue"]["high_water"],
            "live.evicted_flows": stats["evicted_flows"], "live.end_reason": report.reason,
            "data.leaked_threads": leaked, "output.packets": stats["analyzed_packets"]}


def pipeline_replay(case, folder, truth):
    import time

    path = capture_path(case, folder)
    independent = case["independent"]
    config = TrafficConfig()
    for key in ("queue_packets", "max_stream_bytes", "max_flows"):
        if key in independent:
            setattr(config.pipeline, key, independent[key])
    delay = independent.get("consumer_delay_us")
    on_feed = (lambda _: time.sleep(delay / 1e6)) if delay else None
    return Plan(lambda: run_pipeline(path, config, on_feed=on_feed), pipeline_outputs,
                lambda o: sha((o[0].statistics["counters"],
                               [f.to_dict() for f in o[0].analysis.findings])), units=units_of(path, truth))


def cli_monitor(case, folder, truth):
    path = capture_path(case, folder)

    def run():
        process = subprocess.run([sys.executable, str(REPO / "main.py"), "traffic", "monitor",
                                  "--read", str(path)], capture_output=True, text=True, check=True)
        return [json.loads(line) for line in process.stdout.splitlines()]

    def observe(events):
        stats = events[-1]["statistics"]
        return {"output.packets": stats["analyzed_packets"]}
    return Plan(run, observe, lambda e: sha([(x["event"], x.get("id")) for x in e if x["event"] == "finding"]
                                            + [e[-1]["statistics"]["counters"]]),
                units=units_of(path, truth), cpu_children=True)


def pre_scaler(case, folder, truth):
    params = case["input"]["params"]
    data = numbers(params["records"], params["distribution"])

    def run():
        scaler = create("robust")
        scaler.fit(data)
        return scaler.params()
    return Plan(run, lambda r: {"output.records": r["count"]}, sha, units={"records": len(data)})


def pre_fit(case, folder, truth):
    spec, records = pipeline_inputs(case["input"]["params"])
    return Plan(lambda: Pipeline(spec).fit(records, reference="exp"),
                lambda p: {"output.records": p.reference["records"]}, lambda p: p.fingerprint(),
                units={"records": len(records)})


def pre_transform(case, folder, truth):
    params = case["input"]["params"]
    distribution = case["independent"].get("condition", "lognormal")
    spec, records = pipeline_inputs(params, distribution if distribution in ("uniform", "lognormal")
                                    else "lognormal")
    pipeline = Pipeline(spec).fit(records)
    lazy = case["independent"].get("consumption") == "lazy"

    def run():
        if lazy:
            return sum(1 for _ in pipeline.transform(records))
        return list(pipeline.transform(records))
    return Plan(run, lambda r: {"output.records": r if lazy else len(r)},
                None if lazy else sha, events=(records, pipeline.transform_record),
                units={"records": len(records)})


def pre_inverse(case, folder, truth):
    spec, records = pipeline_inputs(case["input"]["params"])
    pipeline = Pipeline(spec).fit(records)
    done = [row["transformed"] for row in pipeline.transform(records)]
    return Plan(lambda: [pipeline.inverse_record(row) for row in done],
                lambda r: {"output.records": len(r)}, sha, events=(done, pipeline.inverse_record),
                units={"records": len(done)})


def pre_serialize(case, folder, truth):
    spec, records = pipeline_inputs(case["input"]["params"])
    pipeline = Pipeline(spec).fit(records)
    target = Path(os.environ["EXPERIMENT_RUN_DIR"]) / "pipeline.json"
    with open(target, "wb") as handle:
        write_pipeline(pipeline, handle)

    def run():
        if case["independent"].get("action") == "load":
            return load_pipeline(str(target)).fingerprint()
        stream = io.BytesIO()
        write_pipeline(pipeline, stream)
        return sha(Pipeline.from_dict(json.loads(stream.getvalue())).fingerprint())
    return Plan(run, lambda r: {}, str, units={"bytes": target.stat().st_size})


def pre_records(case, folder, truth):
    params = case["input"]["params"]
    lines = [json.dumps({"bytes_total": value}).encode() + b"\n"
             for value in numbers(params["records"], params["distribution"])]
    blob = b"".join(lines)
    return Plan(lambda: list(jsonl_records(io.BytesIO(blob))), lambda r: {"output.records": len(r)}, sha,
                events=(lines, lambda line: next(jsonl_records(io.BytesIO(line)))),
                units={"records": len(lines), "bytes": len(blob)})


BY_OPERATION = {
    "pcap.read": pcap_read, "pcap.stream": pcap_stream, "segments.extract": segments_extract,
    "native.parse_batch": native_batch, "reassembly.run": reassembly_run,
    "reassembly.feed": reassembly_feed, "flows.build": flows_build, "flows.aggregate": flows_aggregate,
    "dissect.packets": dissect_packets, "dissect.stream": dissect_stream, "analyze.capture": analyze,
    "analyze.incremental": analyze_incremental, "diagnostics.evaluate": diagnostics_evaluate,
    "report.build": report_build, "report.render": report_render, "csv.render": csv_render,
    "capture.write": capture_write, "pipeline.replay": pipeline_replay, "cli.monitor": cli_monitor,
    "pre.scaler": pre_scaler, "pre.fit": pre_fit, "pre.transform": pre_transform,
    "pre.inverse": pre_inverse, "pre.serialize": pre_serialize, "pre.records": pre_records,
}
