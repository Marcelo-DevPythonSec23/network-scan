"""Executa um caso em um processo novo e grava ``worker.json`` na pasta da execução."""

from __future__ import annotations

import gc
import json
import math
import os
import resource
import sys
import time
import traceback
import tracemalloc
from pathlib import Path

from experiments.assertions import evaluate, status_of

WARMUP = ("THR", "SCA", "LAT")
LATENCY_BUDGET = 20.0  # segundos para repetir uma operação inteira


def memory() -> dict[str, int]:
    values = {}
    with open("/proc/self/status") as handle:
        for line in handle:
            if line.startswith(("VmRSS", "VmHWM")):
                key, value = line.split(":")
                values[key] = int(value.split()[0]) * 1024
    return values


def reset_peak() -> bool:
    try:
        with open("/proc/self/clear_refs", "w") as handle:
            handle.write("5")
        return True
    except OSError:
        return False


def cpu(children: bool) -> float:
    usage = resource.getrusage(resource.RUSAGE_CHILDREN if children else resource.RUSAGE_SELF)
    return usage.ru_utime + usage.ru_stime


def percentiles(samples: list[float]) -> dict:
    """Posto mais próximo."""
    ordered = sorted(samples)
    size = len(ordered)
    mean = math.fsum(ordered) / size

    def at(share: int) -> float:
        return ordered[(size * share + 99) // 100 - 1]
    return {"count": size, "min": ordered[0], "p50": at(50), "p90": at(90), "p95": at(95),
            "p99": at(99), "max": ordered[-1], "mean": mean,
            "stdev": math.sqrt(math.fsum((x - mean) ** 2 for x in ordered) / (size - 1))
            if size > 1 else 0.0}


def slope(points: list[tuple[float, float]]) -> float | None:
    """Mínimos quadrados."""
    if len(points) < 3:
        return None
    mean_x = sum(x for x, _ in points) / len(points)
    mean_y = sum(y for _, y in points) / len(points)
    spread = sum((x - mean_x) ** 2 for x, _ in points)
    return sum((x - mean_x) * (y - mean_y) for x, y in points) / spread if spread else None


def build_plan(case: dict, folder: Path, truth: dict):
    from experiments import executors, scenarios

    fixture = case["input"]["fixture"]
    if case["operation"] == "pipeline.live":
        from experiments import live
        return live.live(case, folder, truth)
    if fixture in scenarios.BY_FIXTURE:
        return scenarios.BY_FIXTURE[fixture](case, folder, truth)
    return executors.BY_OPERATION[case["operation"]](case, folder, truth)


def measure(case: dict, plan, outputs: dict, run_dir: Path) -> None:
    wanted = set(case["measurements"])
    accepted = {item[0] for item in case["acceptance"]}
    latency = case["category"] == "LAT" or "latency.samples" in wanted
    warmup = case["category"] in WARMUP and plan.repeatable and plan.events is None
    if warmup:
        plan.run()
    gc.collect()
    outputs["memory.peak_reset"] = reset_peak()
    before = memory()
    cpu_before, start = cpu(plan.cpu_children), time.perf_counter()
    raw, error, samples = None, None, []
    try:
        if case["category"] == "LAT" and plan.events is not None:
            items, one = plan.events
            clock = time.perf_counter
            for item in items:
                begin = clock()
                one(item)
                samples.append(clock() - begin)
        else:
            raw = plan.run()
    except plan.catches as exc:
        outputs["handled_exception"] = type(exc).__name__
    except Exception as exc:  # a classe e o texto são o dado medido
        error = exc
    wall = time.perf_counter() - start
    after = memory()
    outputs.update({
        "run.completed": error is None, "time.wall_seconds": wall,
        "time.cpu_seconds": cpu(plan.cpu_children) - cpu_before,
        "memory.rss_initial_bytes": before.get("VmRSS"), "memory.rss_peak_bytes": after.get("VmHWM")})
    if error is not None:
        outputs.update({"error.class": type(error).__name__, "error.message": str(error)[:2000]})
        (run_dir / "traceback.txt").write_text("".join(traceback.format_exception(error)))
    else:
        outputs["error.class"] = None
        if raw is not None or not samples:
            outputs.update(plan.observe(raw))
        live_values = outputs.pop("latency.values", None)
        samples = samples or live_values or []
        # latência de operações sem eventos: a operação inteira, repetida
        if latency and not samples and plan.repeatable:
            samples = [wall]
            while len(samples) < 30 and sum(samples) < LATENCY_BUDGET:
                begin = time.perf_counter()
                plan.run()
                samples.append(time.perf_counter() - begin)
    for unit in ("packets", "records", "bytes"):
        count = plan.units.get(unit)
        if count and wall > 0 and error is None and case["category"] != "LAT":
            outputs.setdefault(f"throughput.{unit}_per_second", count / wall)
    if samples:
        with open(run_dir / "latency.jsonl", "x") as handle:
            handle.writelines(f"{value!r}\n" for value in samples)
        outputs["latency.summary"] = percentiles(samples)
    outputs["latency.count"] = len(samples)
    gc.collect()
    outputs["memory.rss_final_bytes"] = memory().get("VmRSS")
    if error is None and "output.digest_stable" in accepted and plan.digest is not None:
        outputs["output.digest_stable"] = plan.digest(raw) == plan.digest(plan.run())
    if error is None and "memory.python_peak_bytes" in wanted and plan.repeatable:
        raw = None
        gc.collect()
        tracemalloc.start()
        try:
            plan.run()
        except plan.catches:
            pass
        outputs["memory.python_peak_bytes"] = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()


def extras(case: dict, plan, outputs: dict) -> None:
    from experiments import scenarios

    # sentinel/leaked vêm de plan.units, que o cenário preenche mesmo quando a
    # exceção esperada interrompe plan.run() (ex.: ROB-049/050); por isso não
    # dependem de outputs["run.completed"].
    if "sentinel" in plan.units:
        import hashlib
        path, digest = plan.units["sentinel"]
        outputs["data.preserved"] = hashlib.sha256(path.read_bytes()).hexdigest() == digest
    if "leaked" in plan.units:
        outputs["data.leaked_threads"] = plan.units["leaked"]
    if not outputs["run.completed"]:
        return
    accepted = {item[0] for item in case["acceptance"]}
    if "output.matches_reference" in accepted:
        outputs["output.matches_reference"] = scenarios.reference_check(case)
    if accepted & {"output.input_unchanged", "output.fields_unchanged"}:
        outputs.update(scenarios.preservation_check(case))
    iterations = case["independent"].get("iterations")
    series = outputs.pop("memory.series", None)
    if iterations:
        series = []
        for number in range(iterations):
            plan.run()
            gc.collect()
            series.append((number, memory()["VmRSS"]))
    if series:
        outputs["memory.growth_bytes_per_unit"] = slope(series)
        outputs["memory.growth_points"] = series[:: max(len(series) // 200, 1)]


def main(job_path: str) -> None:
    job = json.loads(Path(job_path).read_text(encoding="utf-8"))
    case, folder, run_dir = job["case"], Path(job["fixture_dir"]), Path(job["run_dir"])
    os.environ["EXPERIMENT_RUN_DIR"] = str(run_dir)
    truth = json.loads((folder / "fixture.json").read_text(encoding="utf-8"))["truth"]
    outputs: dict = {}
    plan = build_plan(case, folder, truth)
    measure(case, plan, outputs, run_dir)
    extras(case, plan, outputs)
    assertions = evaluate(case["acceptance"], outputs, truth)
    status, failure, reason = status_of(assertions)
    unexpected = not outputs["run.completed"] and not any(
        row["metric"] == "error.class" for row in assertions)
    if unexpected:
        status, failure = "FAILED", "crash"
        reason = f"{outputs['error.class']}: {outputs['error.message'][:400]}"
    unavailable = [m for m in case["measurements"] if outputs.get(m) is None
                   and not (m == "latency.samples" and outputs["latency.count"])]
    if unavailable:
        outputs["measurements.unavailable"] = unavailable
    (run_dir / "worker.json").write_text(json.dumps(
        {"status": status, "failure_class": failure, "reason": reason, "assertions": assertions,
         "metrics": outputs}, ensure_ascii=False, default=repr), encoding="utf-8")


if __name__ == "__main__":
    main(sys.argv[1])
