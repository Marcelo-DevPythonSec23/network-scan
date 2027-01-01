"""Casos ao vivo: pipeline com libpcap em ``lo`` e emissor em outro processo."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

from experiments import executors as ex
from experiments.plan import Plan
from traffic.config import TrafficConfig
from traffic.libpcap_backend import LiveCapture
from traffic.pipeline import CapturePipeline, Limits, LiveSource

REPO = Path(__file__).resolve().parents[1]
MAX_SAMPLES = 200_000


def rss() -> int:
    with open("/proc/self/statm") as handle:
        return int(handle.read().split()[1]) * os.sysconf("SC_PAGE_SIZE")


def live(case, folder, truth):
    if [name for name in os.listdir("/proc/net/dev_snmp6") if name != "lo"] if \
            os.path.isdir("/proc/net/dev_snmp6") else False:
        raise RuntimeError("recusado: casos ao vivo exigem namespace só com loopback")
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    params, independent = case["input"]["params"], case["independent"]
    settings = TrafficConfig()
    for key in ("queue_packets", "backpressure"):
        if key in independent:
            setattr(settings.pipeline, key, independent[key])
    delay = independent.get("consumer_delay_us")
    latencies: list[float] = []
    diagnostic: list[float] = []
    series: list[tuple[int, int]] = []
    findings: set[str] = set()

    def emit(event):
        if event["event"] == "finding":
            findings.add(event["id"])
            diagnostic.append(max(time.time() - event["last_seen"], 0.0))

    def run():
        with LiveCapture("lo", bpf_filter=independent.get("bpf"),
                         buffer_size=independent.get("buffer_bytes")) as capture:
            source = LiveSource(capture)
            pipeline = CapturePipeline(source, emit, config=settings, limits=Limits(0, 0, 0))
            feed = pipeline._analyzer.feed  # instrumentação só no harness

            def measured(packet):
                if delay:
                    time.sleep(delay / 1e6)
                feed(packet)
                if len(latencies) < MAX_SAMPLES:
                    latencies.append(time.time() - packet.timestamp)
            pipeline._analyzer.feed = measured
            sender_result: dict = {}

            def drive():
                try:
                    time.sleep(0.3)
                    process = subprocess.run(
                        [sys.executable, "-m", "experiments.sender", str(folder / "frames.pcap"),
                         str(params["rate_pps"]), params["pattern"]],
                        cwd=REPO, capture_output=True, text=True)
                    if process.returncode:
                        sender_result["error"] = process.stderr[-500:]
                    else:
                        sender_result.update(json.loads(process.stdout))
                    previous, quiet = -1, 0
                    while quiet < 10:  # 2 s sem progresso: capturado e consumido
                        current = (pipeline._captured, pipeline._processing.count)
                        quiet = quiet + 1 if current == previous and pipeline._queue.empty() else 0
                        previous = current
                        series.append((pipeline._processing.count, rss()))
                        time.sleep(0.2)
                finally:
                    pipeline.stop()

            driver = threading.Thread(target=drive)
            driver.start()
            report = pipeline.run()
            driver.join()
        if "error" in sender_result:
            raise RuntimeError(f"emissor falhou: {sender_result['error']}")
        return report, sender_result

    def observe(outcome):
        report, sender = outcome
        out = ex.pipeline_outputs((report, 0))
        stats = report.statistics
        out.update({"live.sent": sender.get("sent"), "live.send_seconds": sender.get("seconds"),
                    "live.dropped_kernel": stats["loss"].get("dropped_by_kernel"),
                    "latency.values": latencies, "diagnostic.values": diagnostic,
                    "memory.series": series, "output.findings": len(findings),
                    "throughput.packets_per_second":
                        stats["analyzed_packets"] / sender["seconds"] if sender.get("seconds") else None})
        return out
    return Plan(run, observe, repeatable=False)
