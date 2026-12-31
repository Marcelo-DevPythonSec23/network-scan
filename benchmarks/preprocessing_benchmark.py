"""Benchmark do Preprocessing Engine.

    python3 benchmarks/preprocessing_benchmark.py --output docs/benchmarks/preprocessing_baseline

Método:

* Dados sintéticos determinísticos (semente fixa).
* Cada par operação/tamanho roda em um processo novo, com um aquecimento
  descartado e N repetições; todas as amostras brutas vão no JSON.
* A geração dos dados fica fora do trecho cronometrado.
* ``peak_alloc_bytes`` é o pico do ``tracemalloc`` em uma execução à parte;
  ``max_rss_kib`` é o pico do processo inteiro (inclui os dados de entrada).
* MB/s só é informado para a operação que lê bytes (JSON Lines).
* Percentis por posto mais próximo: com poucas repetições, p95 é o máximo.

``--distributions`` descreve o efeito de cada algoritmo nos cenários de tráfego.
"""

from __future__ import annotations

import argparse
import gc
import io
import json
import math
import os
import platform
import random
import resource
import statistics
import subprocess
import sys
import time
import tracemalloc
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from preprocessing import Pipeline, create  # noqa: E402
from preprocessing.records import jsonl_records  # noqa: E402

SEED = 20260101
FIELDS = ("bytes_total", "packet_count", "duration_seconds", "retransmissions")
SCALERS = ("standard", "robust", "minmax")


def values(size: int) -> list[float]:
    generator = random.Random(SEED)
    return [generator.lognormvariate(8, 2.5) for _ in range(size)]


def records(size: int) -> list[dict]:
    generator = random.Random(SEED)
    return [{"bytes_total": int(generator.lognormvariate(8, 2.5)),
             "packet_count": 1 + int(generator.paretovariate(1.3)),
             "duration_seconds": generator.expovariate(0.5),
             "retransmissions": 0 if generator.random() < 0.95 else generator.randint(1, 9)}
            for _ in range(size)]


def spec(*steps: str) -> dict:
    return {"id": "bench", "schema": "traffic.flow/1", "groups": [
        {"fields": list(FIELDS), "steps": [{"algorithm": name} for name in steps]}]}


def operation(name: str, size: int):
    """Devolve (função cronometrada, bytes de entrada ou None)."""
    if name.startswith("fit_"):
        data, algorithm = values(size), name[4:]
        return lambda: create(algorithm).fit(data), None
    if name.startswith(("transform_", "inverse_")):
        action, algorithm = name.split("_")
        data = values(size)
        fitted = create(algorithm).fit(data)
        if action == "inverse":
            data = [fitted.transform(value) for value in data]
        method = fitted.transform if action == "transform" else fitted.inverse
        return lambda: [method(value) for value in data], None
    rows = records(size)
    if name == "pipeline_fit_batch":
        return lambda: Pipeline(spec("log1p", "robust")).fit(rows), None
    if name in ("pipeline_fit_batch_standard", "pipeline_fit_incremental_standard"):
        def incremental():
            pipeline = Pipeline(spec("log1p", "standard"))
            for row in rows:
                pipeline.partial_fit(row)
            pipeline.finalize()
            return pipeline

        def batch():
            return Pipeline(spec("log1p", "standard")).fit(rows)

        assert batch().fingerprint() == incremental().fingerprint()
        return (incremental if "incremental" in name else batch), None
    if name == "pipeline_fit_two_passes":
        return lambda: Pipeline(spec("log1p", "standard", "minmax")).fit(rows), None
    pipeline = Pipeline(spec("log1p", "robust")).fit(rows)
    if name == "pipeline_transform":
        return lambda: sum(1 for _ in pipeline.transform(rows)), None
    if name == "pipeline_jsonl":
        data = "".join(json.dumps(row) + "\n" for row in rows).encode()

        def end_to_end():
            for item in pipeline.transform(jsonl_records(io.BytesIO(data))):
                json.dumps(item)

        return end_to_end, len(data)
    raise SystemExit(f"operação desconhecida: {name}")


OPERATIONS = (
    "transform_log1p", "inverse_log1p",
    *(f"{action}_{name}" for name in SCALERS for action in ("fit", "transform", "inverse")),
    "pipeline_fit_batch", "pipeline_fit_batch_standard", "pipeline_fit_incremental_standard",
    "pipeline_fit_two_passes", "pipeline_transform", "pipeline_jsonl",
)


def worker(name: str, size: int, repeats: int) -> dict:
    function, input_bytes = operation(name, size)
    function()  # aquecimento
    wall, cpu = [], []
    for _ in range(repeats):
        gc.collect()
        cpu_start, start = time.process_time(), time.perf_counter()
        function()
        wall.append(time.perf_counter() - start)
        cpu.append(time.process_time() - cpu_start)
    gc.collect()
    tracemalloc.start()
    function()
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    return {"operation": name, "size": size, "wall_seconds": wall, "cpu_seconds": cpu,
            "input_bytes": input_bytes, "peak_alloc_bytes": peak,
            "max_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss}


def percentile(samples: list[float], fraction: float) -> float:
    ordered = sorted(samples)
    return ordered[max(0, math.ceil(fraction * len(ordered)) - 1)]


def summarize(result: dict) -> dict:
    wall = result["wall_seconds"]
    mean = statistics.fmean(wall)
    deviation = statistics.stdev(wall) if len(wall) > 1 else 0.0
    median = statistics.median(wall)
    summary = {"median": median, "mean": mean, "stdev": deviation,
               "p90": percentile(wall, 0.9), "p95": percentile(wall, 0.95),
               "cv": deviation / mean if mean else 0.0,
               "cpu_median": statistics.median(result["cpu_seconds"]),
               "records_per_second": result["size"] / median}
    if result["input_bytes"]:
        summary["mb_per_second"] = result["input_bytes"] / median / 1e6
    return summary


def environment() -> dict:
    cpu = platform.processor()
    try:
        with open("/proc/cpuinfo", encoding="utf-8") as handle:
            cpu = next(line.split(":", 1)[1].strip() for line in handle
                       if line.startswith("model name"))
    except (OSError, StopIteration):
        pass
    try:
        commit = subprocess.run(["git", "describe", "--always", "--dirty"], cwd=ROOT,
                                capture_output=True, text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        commit = "desconhecida"
    return {"cpu": cpu, "cpus": os.cpu_count(), "system": platform.platform(),
            "python": platform.python_version(), "implementation": platform.python_implementation(),
            "project_revision": commit, "load_average": os.getloadavg(),
            "date": time.strftime("%Y-%m-%dT%H:%M:%S%z")}


def render(report: dict) -> str:
    lines = ["# Benchmark do Preprocessing Engine", "",
             "Gerado por `benchmarks/preprocessing_benchmark.py`; amostras brutas no `.json`.",
             "Valores de outra máquina ou condição não são comparáveis com estes.", "",
             "## Ambiente", ""]
    lines += [f"- {key}: {value}" for key, value in report["environment"].items()]
    lines += [f"- repetições: {report['repeats']}; semente: {SEED}; campos no pipeline: "
              f"{len(FIELDS)}", ""]
    for size in report["sizes"]:
        lines += [f"## {size} registros", "",
                  "| operação | mediana ms | média ms | desvio ms | p95 ms | CV | CPU ms "
                  "| registros/s | MB/s | pico alocado MiB | RSS máx MiB |",
                  "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
        for row in report["results"]:
            if row["size"] != size:
                continue
            s = row["summary"]
            speed = f"{s['mb_per_second']:.1f}" if "mb_per_second" in s else "—"
            lines.append(
                f"| {row['operation']} | {s['median'] * 1e3:.3f} | {s['mean'] * 1e3:.3f} "
                f"| {s['stdev'] * 1e3:.3f} | {s['p95'] * 1e3:.3f} | {s['cv']:.1%} "
                f"| {s['cpu_median'] * 1e3:.3f} | {s['records_per_second']:,.0f} | {speed} "
                f"| {row['peak_alloc_bytes'] / 2**20:.2f} | {row['max_rss_kib'] / 1024:.0f} |")
        lines.append("")
    return "\n".join(lines)


def skewness(data: list[float]) -> float | None:
    mean, deviation = statistics.fmean(data), statistics.pstdev(data)
    if not deviation:
        return None
    return statistics.fmean(((value - mean) / deviation) ** 3 for value in data)


def distributions() -> str:
    from preprocessing.records import flow_records
    from tests.tools.preprocessing_scenarios import SCENARIOS
    from traffic.analysis import analyze_capture

    lines = ["| cenário | n | zeros | algoritmo | mínimo | mediana | máximo | assimetria |",
             "|---|---:|---:|---|---:|---:|---:|---:|"]
    for field in ("bytes_total", "retransmissions"):
        for name, build in SCENARIOS.items():
            if field == "retransmissions" and name != "many_zeros":
                continue
            data = [float(row[field]) for row in flow_records(analyze_capture(build()).flows)]
            logs = [math.log1p(value) for value in data]
            variants = [("original", data), ("log1p", logs)]
            for scaler in SCALERS:
                fitted = create(scaler).fit(logs)
                variants.append((f"log1p+{scaler}", [fitted.transform(v) for v in logs]))
            label = name if field == "bytes_total" else f"{name} (retransmissões)"
            for algorithm, output in variants:
                skew = skewness(output)
                lines.append(
                    f"| {label} | {len(data)} | {data.count(0)} | {algorithm} "
                    f"| {min(output):.4g} | {statistics.median(output):.4g} | {max(output):.4g} "
                    f"| {'—' if skew is None else f'{skew:.2f}'} |")
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--size", type=int, action="append", help="registros (repetível)")
    parser.add_argument("--repeats", type=int, default=15)
    parser.add_argument("--operation", action="append", choices=OPERATIONS)
    parser.add_argument("--output", help="prefixo dos arquivos .json e .md")
    parser.add_argument("--distributions", action="store_true")
    parser.add_argument("--worker", nargs=2, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.distributions:
        print(distributions())
        return
    if args.worker:
        print(json.dumps(worker(args.worker[0], int(args.worker[1]), args.repeats)))
        return
    sizes = args.size or [1_000, 10_000, 100_000]
    report: dict = {"environment": environment(), "repeats": args.repeats, "sizes": sizes,
                    "results": []}
    for size in sizes:
        for name in args.operation or OPERATIONS:
            done = subprocess.run(
                [sys.executable, __file__, "--worker", name, str(size),
                 "--repeats", str(args.repeats)], capture_output=True, text=True, check=True)
            result = json.loads(done.stdout)
            result["summary"] = summarize(result)
            report["results"].append(result)
            print(f"{name} n={size}: {result['summary']['median'] * 1e3:.3f} ms", file=sys.stderr)
    text = render(report)
    if args.output:
        Path(args.output + ".json").write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")
        Path(args.output + ".md").write_text(text + "\n", encoding="utf-8")
    else:
        print(text)


if __name__ == "__main__":
    main()
