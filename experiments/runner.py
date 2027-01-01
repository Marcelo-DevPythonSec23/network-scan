"""Runner experimental. Cada execução é um processo novo; nada é sobrescrito.

    python3 -m experiments.runner list [--group THR]
    python3 -m experiments.runner run --all | --group G | --id ID... [--repeat N]
    python3 -m experiments.runner run --campaign C --resume
    python3 -m experiments.runner status [--campaign C]
    python3 -m experiments.runner export --campaign C
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import random
import secrets
import signal
import subprocess
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from experiments import FRAMEWORK_VERSION, environment
from experiments.cases import SEED
from experiments.collector import Collector
from experiments.registry import case_hash, load_cases, validate
from experiments.schema_validation import load_schema, validate_instance

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parent
RESULTS = ROOT / "results"
WORKER = (sys.executable, "-m", "experiments.worker")


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def write_new(path: Path, value: object) -> None:
    with open(path, "x", encoding="utf-8") as handle:
        json.dump(value, handle, ensure_ascii=False, indent=1)


def _events(path: Path, run_id: str, rows: list[tuple[str, str, str]]) -> None:
    with open(path, "a", encoding="utf-8") as handle:
        for level, kind, message in rows:
            handle.write(json.dumps({"run_id": run_id, "t_monotonic_ns": time.monotonic_ns(),
                                     "level": level, "kind": kind, "message": message},
                                    ensure_ascii=False) + "\n")


def _tail(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")[-1500:]
    except OSError:
        return ""


def _fixture(case: dict, cache: Path) -> tuple[Path | None, dict, str | None]:
    """Gera a entrada em outro processo, para não contaminar a memória do medido."""
    key = hashlib.sha256(json.dumps([case["input"], SEED, environment.framework_sha256()],
                                    sort_keys=True).encode()).hexdigest()[:20]
    folder = cache / key
    if not (folder / "fixture.json").exists():
        process = subprocess.run(
            [sys.executable, "-m", "experiments.fixtures", case["input"]["fixture"],
             json.dumps(case["input"]["params"]), str(folder)],
            cwd=REPO, capture_output=True, text=True, timeout=1200)
        if process.returncode:
            return None, {}, f"gerador falhou: {process.stderr[-800:]}"
    info = json.loads((folder / "fixture.json").read_text(encoding="utf-8"))
    return folder, info, None


def execute(case: dict, run_dir: Path, *, ids: dict, capabilities: set[str], cache: Path,
            base: dict, repetition: int, order: int, interval: float = 0.1,
            command: tuple[str, ...] = WORKER) -> dict:
    """Uma execução completa; sempre grava ``metadata.json`` e ``result.json``."""
    run_dir.mkdir(parents=True)
    events = run_dir / "events.jsonl"
    metadata = {
        **ids, "schema_version": "1", "case_sha256": case_hash(case), "started_utc": now(),
        "phase": "measured", "repetition": repetition, "order_index": order, "seed": SEED,
        "fixture_sha256": None, "arguments": sys.argv[1:], "config_sha256": None,
        "sampling_interval_ms": int(interval * 1000) or None, "framework_version": FRAMEWORK_VERSION,
        **base, **environment.momentary(),
        "network_interface": "lo (namespace isolado)" if "userns" in case["requires"] else None,
        "background_load_note": "desktop não ocioso; apenas load_average registrado",
    }
    result = {**ids, "status": "ERROR", "failure_class": "harness_error", "reason": None,
              "assertions": [], "metrics": {}, "setup_seconds": None, "finished_utc": ""}

    def finish() -> dict:
        result["finished_utc"] = now()
        for name, value in (("run_metadata", metadata), ("result", result)):
            if problems := validate_instance(value, load_schema(name)):
                _events(events, ids["run_id"], [("error", "schema", "; ".join(problems[:5]))])
        write_new(run_dir / "metadata.json", metadata)
        write_new(run_dir / "result.json", result)
        return result

    if missing := sorted(set(case["requires"]) - capabilities):
        result.update(status="SKIPPED", failure_class="missing_capability",
                      reason=f"capacidade ausente: {', '.join(missing)}")
        return finish()
    started = time.monotonic()
    folder, info, error = _fixture(case, cache)
    if error:
        result["reason"] = error
        return finish()
    metadata["fixture_sha256"] = info.get("sha256")
    result["setup_seconds"] = time.monotonic() - started

    job = run_dir / "job.json"
    write_new(job, {"case": case, "fixture_dir": str(folder), "run_dir": str(run_dir)})
    argv = [*command, str(job)]
    if "userns" in case["requires"]:
        argv = ["unshare", "-Urn", *argv]
    with open(run_dir / "worker.stderr", "x") as stderr, open(run_dir / "worker.stdout", "x") as stdout:
        process = subprocess.Popen(argv, cwd=REPO, stdout=stdout, stderr=stderr,
                                   start_new_session=True,
                                   env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
        collector = Collector(process.pid, run_dir / "samples.jsonl", ids["run_id"], interval)
        timed_out = False
        try:
            process.wait(case["timeout_seconds"])
        except subprocess.TimeoutExpired:
            timed_out = True
        except KeyboardInterrupt:
            result.update(status="CANCELLED", failure_class=None, reason="interrompido pelo usuário")
            raise
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
            collector.stop()
            if result["status"] == "CANCELLED":
                finish()
    output = run_dir / "worker.json"
    if timed_out:
        result.update(status="TIMEOUT", failure_class="timeout",
                      reason=f"excedeu {case['timeout_seconds']} s")
    elif process.returncode or not output.exists():
        kind = "resource_limit" if process.returncode == -signal.SIGKILL else "crash"
        result.update(failure_class=kind, reason=f"worker saiu com {process.returncode}: "
                      f"{_tail(run_dir / 'worker.stderr')}")
    else:
        data = json.loads(output.read_text(encoding="utf-8"))
        result.update({key: data[key] for key in ("status", "failure_class", "reason",
                                                  "assertions", "metrics")})
    _events(events, ids["run_id"], [("info" if result["status"] == "PASSED" else "warning",
                                     "status", f"{result['status']} {result['reason'] or ''}"[:500])])
    return finish()


def plan(cases: list[dict], repeat: int, seed: int) -> list[tuple[str, int]]:
    order = [(case["id"], repetition) for repetition in range(repeat) for case in cases]
    random.Random(seed).shuffle(order)
    return order


def finished(campaign: Path) -> dict[tuple[str, int], dict]:
    """Execuções concluídas; as canceladas não contam e serão refeitas."""
    done = {}
    for path in sorted(campaign.glob("*/*/result.json")):
        result = json.loads(path.read_text(encoding="utf-8"))
        meta = json.loads((path.parent / "metadata.json").read_text(encoding="utf-8"))
        if result["status"] != "CANCELLED":
            done[(result["test_id"], meta["repetition"])] = result
    return done


def run_campaign(campaign_id: str, cases: list[dict], order: list[tuple[str, int]],
                 results: Path = RESULTS, *, interval: float = 0.1, quiet: bool = False) -> Counter:
    campaign = results / "raw" / campaign_id
    by_id = {case["id"]: case for case in cases}
    done = finished(campaign)
    capabilities, base = environment.capabilities(), environment.snapshot()
    tally: Counter = Counter()
    for position, (test_id, repetition) in enumerate(order):
        if (test_id, repetition) in done:
            continue
        run_id = f"r{repetition:03d}-{secrets.token_hex(4)}"
        result = execute(
            by_id[test_id], campaign / test_id / run_id, capabilities=capabilities,
            ids={"campaign_id": campaign_id, "test_id": test_id, "run_id": run_id}, base=base,
            cache=results / "fixtures", repetition=repetition, order=position, interval=interval)
        tally[result["status"]] += 1
        if not quiet:
            print(f"[{position + 1}/{len(order)}] {test_id} {result['status']}"
                  + (f"  {result['reason'][:160]}" if result["reason"] else ""), flush=True)
    return tally


def _latest(results: Path) -> str | None:
    names = sorted(path.name for path in (results / "manifests").glob("*.json"))
    return names[-1][:-5] if names else None


def command_run(args, results: Path) -> int:
    cases = load_cases()
    if problems := validate(cases):
        print("\n".join(problems[:10]), file=sys.stderr)
        return 2
    manifests = results / "manifests"
    manifests.mkdir(parents=True, exist_ok=True)
    if args.resume:
        campaign = args.campaign or _latest(results)
        manifest = json.loads((manifests / f"{campaign}.json").read_text(encoding="utf-8"))
        changed = [c["id"] for c in cases if c["id"] in manifest["cases"]
                   and manifest["cases"][c["id"]] != case_hash(c)]
        if changed:
            print(f"casos mudaram desde o início da campanha: {changed[:5]}", file=sys.stderr)
            return 2
        order = [tuple(item) for item in manifest["order"]]
    else:
        chosen = [c for c in cases if args.all or c["category"] in (args.group or [])
                  or c["id"] in (args.id or [])]
        if not chosen:
            print("nenhum caso selecionado (use --all, --group ou --id)", file=sys.stderr)
            return 2
        campaign = args.campaign or datetime.now(timezone.utc).strftime("c%Y%m%dT%H%M%SZ")
        order = plan(chosen, args.repeat, args.seed)
        write_new(manifests / f"{campaign}.json", {
            "campaign_id": campaign, "created_utc": now(), "seed": args.seed, "repeat": args.repeat,
            "sampling_interval_ms": args.interval_ms, "order": order,
            "cases": {c["id"]: case_hash(c) for c in chosen}})
    print(f"campanha {campaign}: {len(order)} execuções planejadas", flush=True)
    try:
        tally = run_campaign(campaign, cases, order, results, interval=args.interval_ms / 1000)
    except KeyboardInterrupt:
        print(f"interrompida; retome com: run --resume --campaign {campaign}", file=sys.stderr)
        return 130
    print(dict(tally))
    return 0


def summary(results: Path, campaign: str) -> dict:
    manifest = json.loads((results / "manifests" / f"{campaign}.json").read_text(encoding="utf-8"))
    done = finished(results / "raw" / campaign)
    tally = Counter(result["status"] for result in done.values())
    tally["NOT_EXECUTED"] = sum(tuple(item) not in done for item in manifest["order"])
    return {"campaign_id": campaign, "planned": len(manifest["order"]), **tally}


def command_status(args, results: Path) -> int:
    campaign = args.campaign or _latest(results)
    if campaign is None:
        print("nenhuma campanha")
        return 0
    print(json.dumps(summary(results, campaign), ensure_ascii=False))
    return 0


def command_export(args, results: Path) -> int:
    """Uma linha por execução; os dados brutos não são tocados."""
    campaign = args.campaign or _latest(results)
    folder = results / "processed" / campaign
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"runs_{datetime.now(timezone.utc):%Y%m%dT%H%M%S%fZ}.csv"
    done = finished(results / "raw" / campaign)
    with open(path, "x", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["campaign_id", "test_id", "run_id", "repetition", "status",
                         "failure_class", "reason", "wall_seconds", "cpu_seconds", "rss_peak_bytes"])
        for (test_id, repetition), result in sorted(done.items()):
            metrics = result["metrics"]
            writer.writerow([campaign, test_id, result["run_id"], repetition, result["status"],
                             result["failure_class"], result["reason"],
                             metrics.get("time.wall_seconds"), metrics.get("time.cpu_seconds"),
                             metrics.get("memory.rss_peak_bytes")])
    print(path)
    return 0


def main(argv: list[str] | None = None, results: Path = RESULTS) -> int:
    parser = argparse.ArgumentParser(description="Runner experimental do NEXUS")
    actions = parser.add_subparsers(dest="action", required=True)
    listing = actions.add_parser("list")
    listing.add_argument("--group", action="append")
    run = actions.add_parser("run")
    run.add_argument("--all", action="store_true")
    run.add_argument("--group", action="append")
    run.add_argument("--id", action="append")
    run.add_argument("--repeat", type=int, default=1)
    run.add_argument("--seed", type=int, default=SEED)
    run.add_argument("--interval-ms", type=int, default=100, help="0 desliga o coletor")
    run.add_argument("--campaign")
    run.add_argument("--resume", action="store_true")
    for name in ("status", "export"):
        actions.add_parser(name).add_argument("--campaign")
    args = parser.parse_args(argv)
    if args.action == "list":
        for case in load_cases():
            if not args.group or case["category"] in args.group:
                print(case["id"], case["description"])
        return 0
    return {"run": command_run, "status": command_status, "export": command_export}[args.action](
        args, results)


if __name__ == "__main__":
    raise SystemExit(main())
