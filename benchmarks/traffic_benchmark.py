"""Benchmark formal do módulo ``traffic``.

    make -C native
    python3 benchmarks/traffic_benchmark.py --output docs/benchmarks/traffic_baseline

Método:

* Capturas sintéticas determinísticas (semente fixa); o SHA-256 vai no relatório.
* Cada par cenário/operação roda em um processo novo, com aquecimento descartado
  e N repetições; publica-se mediana, mínimo e coeficiente de variação (CV).
* A preparação (ler o arquivo, montar buffers) fica fora do trecho cronometrado.
* Memória é o pico alocado durante a operação (``tracemalloc``, em uma execução à
  parte, que não entra nos tempos). Em processos completos é o pico de RSS.
* Cada operação devolve um resumo do resultado. Variantes do mesmo trabalho com
  resumos diferentes invalidam a execução: velocidade sem correção não conta.
* ``--live`` mede captura real em namespace de rede isolado, sem privilégio.
"""

from __future__ import annotations

import argparse
import ctypes
import gc
import hashlib
import json
import os
import platform
import random
import resource
import shutil
import statistics
import struct
import subprocess
import sys
import tempfile
import time
import tracemalloc
from array import array
from pathlib import Path
from typing import Callable

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from traffic import native_fast  # noqa: E402
from traffic.analysis import analyze_capture  # noqa: E402
from traffic.bpf import filter_packets  # noqa: E402
from traffic.dissect import DissectionEngine  # noqa: E402
from traffic.filters import apply_filters  # noqa: E402
from traffic.flows import build_flows  # noqa: E402
from traffic.libpcap_backend import is_available as libpcap_available, load_libpcap  # noqa: E402
from traffic.pcap import read_capture  # noqa: E402
from traffic.reassembly import reassemble_tcp  # noqa: E402
from traffic.segments import iter_tcp_segments  # noqa: E402

SEED = 20260101

# --------------------------------------------------------------------- cenários


def _frame(src: tuple[int, int], dst: tuple[int, int], seq: int, ack: int, flags: int,
           payload: bytes) -> bytes:
    return (b"\x02\0\0\0\0\x01\x02\0\0\0\0\x02\x08\0"
            + struct.pack(">BBHHHBBHII", 0x45, 0, 40 + len(payload), 0, 0x4000, 64, 6, 0,
                          src[0], dst[0])
            + struct.pack(">HHIIBBHHH", src[1], dst[1], seq % 2**32, ack % 2**32, 0x50, flags,
                          65535, 0, 0) + payload)


def _udp(generator: random.Random, size: int) -> bytes:
    body = generator.randbytes(size)
    return (b"\x02\0\0\0\0\x01\x02\0\0\0\0\x02\x08\0"
            + struct.pack(">BBHHHBBHII", 0x45, 0, 28 + size, 0, 0, 64, 17, 0,
                          generator.randrange(2**32), 0x0A000002)
            + struct.pack(">HHHH", 40000, 5000, 8 + size, 0) + body)


def _connection(number: int, segments: int, size: int, generator: random.Random) -> list[bytes]:
    client = (0x0A000000 + number // 60000 + 1, 1024 + number % 60000)
    server = (0xC0000201, 80 if number % 2 == 0 else 443)
    cs, ss = generator.randrange(2**32), generator.randrange(2**32)
    frames = [_frame(client, server, cs, 0, 0x02, b""),
              _frame(server, client, ss, cs + 1, 0x12, b""),
              _frame(client, server, cs + 1, ss + 1, 0x10, b"")]
    pool = generator.randbytes(size * 2)
    for index in range(segments):
        start = index % size
        frames.append(_frame(server, client, ss + 1 + index * size, cs + 1, 0x10,
                             pool[start : start + size]))
        if index % 2:
            frames.append(_frame(client, server, cs + 1, ss + 1 + (index + 1) * size, 0x10, b""))
    end = ss + 1 + segments * size
    frames.append(_frame(server, client, end, cs + 1, 0x11, b""))
    frames.append(_frame(client, server, cs + 1, end + 1, 0x11, b""))
    frames.append(_frame(server, client, end + 1, cs + 2, 0x10, b""))
    return frames


def _interleave(connections: list[list[bytes]], generator: random.Random) -> list[bytes]:
    order = [index for index, frames in enumerate(connections) for _ in frames]
    generator.shuffle(order)
    iterators = [iter(frames) for frames in connections]
    return [next(iterators[index]) for index in order]


def _bulk(segments: int) -> Callable[[random.Random], list[bytes]]:
    return lambda generator: _connection(0, segments, 1448, generator)


def _small_packets(generator: random.Random) -> list[bytes]:
    return _interleave([_connection(i, 1000, 16, generator) for i in range(40)], generator)


def _many_flows(generator: random.Random) -> list[bytes]:
    return _interleave([_connection(i, 2, 200, generator) for i in range(8000)], generator)


def _degraded(generator: random.Random) -> list[bytes]:
    """5% de reenvios e 10% de trocas de ordem; nenhum byte é perdido."""
    frames = _interleave([_connection(i, 600, 1000, generator) for i in range(50)], generator)
    output: list[bytes] = []
    for frame in frames:
        output.append(frame)
        if generator.random() < 0.05:
            output.append(output[-generator.randint(1, min(200, len(output)))])
        if len(output) > 5 and generator.random() < 0.10:
            other = generator.randint(2, 5)
            output[-1], output[-other] = output[-other], output[-1]
    return output


def _mixed(generator: random.Random) -> list[bytes]:
    """Metade TCP; o resto é UDP, ARP e TCP com VLAN (fora do caminho nativo)."""
    frames = _interleave([_connection(i, 200, 500, generator) for i in range(100)], generator)
    output = []
    for frame in frames:
        output.append(frame)
        kind = generator.randrange(6)
        if kind < 4:
            output.append(_udp(generator, generator.randrange(20, 800)))
        elif kind == 4:
            output.append(b"\xff" * 12 + b"\x08\x06" + b"\0" * 46)
        else:
            output.append(frame[:12] + b"\x81\x00\x00\x05" + frame[12:])
    return output


SCENARIOS: dict[str, tuple[str, Callable[[random.Random], list[bytes]]]] = {
    "small": ("1 fluxo, pacotes de 1448 B", _bulk(700)),
    "medium": ("1 fluxo, pacotes de 1448 B", _bulk(13_000)),
    "large": ("1 fluxo, pacotes de 1448 B", _bulk(130_000)),
    "small_packets": ("40 fluxos, payload de 16 B", _small_packets),
    "many_flows": ("8000 conexões curtas", _many_flows),
    "degraded": ("50 fluxos com reenvio e reordenação", _degraded),
    "mixed": ("TCP, UDP, ARP e VLAN", _mixed),
}


def write_scenario(name: str, path: Path) -> dict:
    frames = SCENARIOS[name][1](random.Random(SEED))
    with open(path, "wb") as handle:
        handle.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
        for index, frame in enumerate(frames):
            handle.write(struct.pack("<IIII", 1_700_000_000 + index // 100_000,
                                     index % 100_000 * 10, len(frame), len(frame)))
            handle.write(frame)
    with open(path, "rb") as handle:
        digest = hashlib.file_digest(handle, "sha256").hexdigest() if hasattr(
            hashlib, "file_digest") else hashlib.sha256(handle.read()).hexdigest()
    return {"description": SCENARIOS[name][0], "packets": len(frames),
            "bytes": path.stat().st_size, "sha256": digest}


# -------------------------------------------------------------------- operações
# Cada fábrica recebe o caminho e devolve (função cronometrada, resumo do resultado).


def _digest(items) -> str:
    state = hashlib.sha256()
    for item in items:
        state.update(repr(item).encode())
    return state.hexdigest()[:16]


def _op_read(path: str):
    return lambda: read_capture(path), lambda capture: capture.packet_count


def _op_parse(native: bool):
    def factory(path: str):
        packets = read_capture(path).packets

        def run():
            count = 0
            for _ in iter_tcp_segments(packets, use_native=native):
                count += 1
            return count

        def check(_count):
            return _digest(s.as_tuple() for s in iter_tcp_segments(packets, use_native=native))
        return run, check
    return factory


def _op_parse_c(path: str):
    """Somente a função C, sem montar objetos Python: o piso de custo do parsing."""
    frames = [packet.data for packet in read_capture(path).packets]
    function = native_fast._load_batch()
    assert function is not None
    buffer = b"".join(frames)
    lengths = array("I", map(len, frames))
    output = ctypes.create_string_buffer(native_fast._ROW.size * len(frames))

    def run():
        # ``lengths`` precisa continuar referenciado: o C recebe só o endereço.
        done = function(buffer, len(buffer), lengths.buffer_info()[0], len(frames), output)
        if done != len(frames):
            raise RuntimeError(f"C processou {done} de {len(frames)} quadros")
        return done
    return run, lambda done: done


def _op_parse_per_packet(path: str):
    frames = [packet.data for packet in read_capture(path).packets]

    def run():
        count = 0
        for frame in frames:
            count += native_fast.parse_ipv4_tcp(frame) is not None
        return count
    return run, lambda count: count


def _op_reassemble(native: bool):
    def factory(path: str):
        packets = read_capture(path).packets

        def check(result):
            return _digest(
                (s.key, s.session, s.state, s.complete, s.event_counts(),
                 [hashlib.sha256(d.data).hexdigest() for d in s.directions.values()])
                for s in result.streams)
        return lambda: reassemble_tcp(packets, use_native=native), check
    return factory


def _op_flows(path: str):
    packets = list(read_capture(path).packets)
    return lambda: build_flows(packets), len


def _op_dissect(path: str):
    packets = read_capture(path).packets

    def run():
        engine = DissectionEngine()
        return sum(len(engine.dissect(packet).layers) for packet in packets)
    return run, lambda layers: layers


def _op_analyze(path: str):
    packets = read_capture(path).packets
    return (lambda: analyze_capture(packets),
            lambda result: [len(result.flows), len(result.streams), len(result.findings)])


def _op_filter_python(path: str):
    packets = list(read_capture(path).packets)
    return (lambda: apply_filters(packets, protocol="tcp", port=80),
            lambda chosen: _digest(p.index for p in chosen))


def _op_filter_bpf(path: str):
    packets = list(read_capture(path).packets)
    # Em BPF "tcp port 80" ignora quadros com VLAN; o filtro Python os aceita.
    expression = "tcp port 80 or (vlan and tcp port 80)"
    return (lambda: filter_packets(packets, expression),
            lambda chosen: _digest(p.index for p in chosen))


def _op_command(*command: str):
    def factory(path: str):
        arguments = [path if item == "{}" else item for item in command]
        return (lambda: subprocess.run(arguments, stdout=subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL, check=True).returncode,
                lambda code: code)
    return factory


OPERATIONS: dict[str, tuple[str, Callable]] = {
    "read": ("Leitura do arquivo (Python)", _op_read),
    "parse_python": ("Extração TCP: Python puro", _op_parse(False)),
    "parse_hybrid": ("Extração TCP: híbrido em lote", _op_parse(True)),
    "parse_per_packet": ("Cabeçalho TCP: C, uma chamada ctypes por pacote", _op_parse_per_packet),
    "parse_c": ("Cabeçalho TCP: somente C", _op_parse_c),
    "reassemble_python": ("Reassembly: Python puro", _op_reassemble(False)),
    "reassemble_hybrid": ("Reassembly: híbrido", _op_reassemble(True)),
    "flows": ("Fluxos (Python)", _op_flows),
    "dissect": ("Decodificação de todas as camadas (Python)", _op_dissect),
    "analyze": ("Análise completa: fluxos, streams, aplicação e regras", _op_analyze),
    "filter_python": ("Filtro tcp+porta: Python", _op_filter_python),
    "filter_bpf": ("Filtro tcp+porta: BPF/libpcap", _op_filter_bpf),
    "cli_follow": ("Processo completo: traffic follow", _op_command(
        sys.executable, str(ROOT / "main.py"), "traffic", "follow", "{}")),
    "cli_monitor": ("Processo completo: traffic monitor --read", _op_command(
        sys.executable, str(ROOT / "main.py"), "traffic", "monitor", "--read", "{}")),
    "tshark": ("Processo completo: tshark (tcp.analysis)", _op_command(
        "tshark", "-n", "-r", "{}", "-T", "fields", "-e", "tcp.analysis.flags")),
}
NATIVE = {"parse_hybrid", "parse_per_packet", "parse_c", "reassemble_hybrid"}
EXTERNAL = {"cli_follow", "cli_monitor", "tshark"}
# Variantes que precisam produzir exatamente o mesmo resultado.
EQUIVALENT = (("parse_python", "parse_hybrid"), ("reassemble_python", "reassemble_hybrid"),
              ("filter_python", "filter_bpf"))


def run_worker(operation: str, path: str, repeats: int) -> dict:
    function, summarize = OPERATIONS[operation][1](path)
    who = resource.RUSAGE_CHILDREN if operation in EXTERNAL else resource.RUSAGE_SELF

    def cpu() -> float:
        usage = resource.getrusage(who)
        return usage.ru_utime + usage.ru_stime

    result = function()  # aquecimento
    summary = summarize(result)
    del result
    wall: list[float] = []
    cpu_times: list[float] = []
    for _ in range(repeats):
        gc.collect()
        cpu_start, start = cpu(), time.perf_counter()
        result = function()
        wall.append(time.perf_counter() - start)
        cpu_times.append(cpu() - cpu_start)
        del result
    if operation in EXTERNAL:
        peak = resource.getrusage(who).ru_maxrss * 1024
    else:
        gc.collect()
        tracemalloc.start()
        result = function()
        peak = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
        del result
    return {"wall_seconds": wall, "cpu_seconds": cpu_times, "result": summary,
            "peak_memory_bytes": peak}


def measure(operation: str, path: Path, repeats: int, info: dict) -> dict:
    output = subprocess.run(
        [sys.executable, __file__, "--worker", operation, str(path), "--repeats", str(repeats)],
        capture_output=True, text=True, check=False)
    if output.returncode != 0:
        raise SystemExit(f"falha em {operation}: {output.stderr[-2000:]}")
    data = json.loads(output.stdout)
    wall = data["wall_seconds"]
    median = statistics.median(wall)
    data.update(
        median_seconds=median, min_seconds=min(wall),
        cv=statistics.stdev(wall) / statistics.mean(wall) if len(wall) > 1 else 0.0,
        cpu_utilization=sum(data["cpu_seconds"]) / sum(wall),
        packets_per_second=info["packets"] / median,
        megabytes_per_second=info["bytes"] / median / 1e6,
        microseconds_per_packet=median / info["packets"] * 1e6,
    )
    return data


# ---------------------------------------------------------------- captura ao vivo


def measure_live(repeats: int) -> list[dict]:
    probe = ROOT / "tests" / "tools" / "live_capture_probe.py"
    rows = []
    for rate, payload, buffer_size in (
        (5_000, 200, None), (20_000, 200, None), (50_000, 200, None),
        (0, 200, None), (0, 1400, None), (0, 1400, 65536), (0, 1400, 32 * 1024 * 1024),
    ):
        runs = []
        for _ in range(repeats):
            command = ["unshare", "-Urn", sys.executable, str(probe), "--matching", "40000",
                       "--other", "0", "--payload", str(payload), "--rate", str(rate),
                       "--timeout", "12"]
            if buffer_size:
                command += ["--buffer-size", str(buffer_size)]
            # Sem os últimos pacotes a sonda só termina no timeout: limita a espera.
            command[command.index("--timeout") + 1] = str(40_000 / rate + 2 if rate else 4)
            report = json.loads(subprocess.run(command, capture_output=True, text=True,
                                               check=True, timeout=60).stdout)
            sent, captured = report["sent_matching"], report["captured"]
            runs.append({
                "sent_pps": sent / report["send_seconds"], "sent": sent, "captured": captured,
                "missing": sent - captured, "dropped_by_kernel": report["dropped_by_kernel"],
                "in_order": report["sequence"] == sorted(report["sequence"]),
                "max_rss_kib": report["max_rss_kib"],
            })
        rows.append({"target_pps": rate or None, "payload": payload,
                     "buffer_size": buffer_size, "runs": runs})
    return rows


# --------------------------------------------------------------------- relatório


def environment() -> dict:
    def command(*arguments: str) -> str | None:
        try:
            return subprocess.run(arguments, capture_output=True, text=True, cwd=ROOT,
                                  check=True).stdout.strip().splitlines()[0]
        except (OSError, subprocess.CalledProcessError, IndexError):
            return None

    cpu = None
    try:
        for line in Path("/proc/cpuinfo").read_text(encoding="utf-8").splitlines():
            if line.startswith("model name"):
                cpu = line.split(":", 1)[1].strip()
                break
    except OSError:
        pass
    libpcap = load_libpcap().pcap_lib_version().decode() if libpcap_available() else None
    return {
        "date": time.strftime("%Y-%m-%d"),
        "python": platform.python_version(), "implementation": platform.python_implementation(),
        "system": f"{platform.system()} {platform.release()} {platform.machine()}",
        "cpu": cpu, "logical_cpus": os.cpu_count(),
        "load_average": list(os.getloadavg()) if hasattr(os, "getloadavg") else None,
        "libpcap": libpcap, "tshark": command("tshark", "--version"),
        "compiler": command("cc", "--version"),
        "git_commit": command("git", "rev-parse", "HEAD"),
        "git_dirty": command("git", "status", "--porcelain") is not None,
    }


def render(report: dict) -> str:
    env = report["environment"]
    lines = [
        "# Benchmark do módulo traffic", "",
        "Gerado por `benchmarks/traffic_benchmark.py`; os dados brutos, com todas as "
        "repetições, estão no JSON de mesmo nome.", "",
        "## Ambiente", "",
        *(f"- **{key}**: {value}" for key, value in env.items()),
        f"- **repetições**: {report['repeats']} por medição, após aquecimento", "",
        "## Cenários", "",
        "| Cenário | Descrição | Pacotes | MB | SHA-256 |", "|---|---|---:|---:|---|",
    ]
    for name, data in report["scenarios"].items():
        lines.append(f"| {name} | {data['description']} | {data['packets']} | "
                     f"{data['bytes'] / 1e6:.1f} | `{data['sha256'][:16]}…` |")
    for name, data in report["scenarios"].items():
        lines += ["", f"## {name}", "",
                  "| Operação | Mediana (ms) | CV | µs/pacote | Pacotes/s | MB/s | CPU | Memória (MiB) |",
                  "|---|---:|---:|---:|---:|---:|---:|---:|"]
        for operation, result in data["operations"].items():
            lines.append(
                f"| {OPERATIONS[operation][0]} | {result['median_seconds'] * 1e3:.2f} | "
                f"{result['cv']:.1%} | {result['microseconds_per_packet']:.3f} | "
                f"{result['packets_per_second']:,.0f} | {result['megabytes_per_second']:,.0f} | "
                f"{result['cpu_utilization']:.0%} | {result['peak_memory_bytes'] / 2**20:.1f} |")
    lines += ["", "## Ganhos relativos (razão das medianas)", "",
              "Valores acima de 1 indicam que a segunda variante é mais rápida.", "",
              "| Cenário | Extração: híbrido/Python | Extração: ctypes por pacote/Python | "
              "Reassembly: híbrido/Python | Filtro: BPF/Python |", "|---|---:|---:|---:|---:|"]
    for name, data in report["scenarios"].items():
        operations = data["operations"]

        def ratio(slow: str, fast: str) -> str:
            if slow not in operations or fast not in operations:
                return "–"
            return f"{operations[slow]['median_seconds'] / operations[fast]['median_seconds']:.2f}×"
        lines.append(f"| {name} | {ratio('parse_python', 'parse_hybrid')} | "
                     f"{ratio('parse_python', 'parse_per_packet')} | "
                     f"{ratio('reassemble_python', 'reassemble_hybrid')} | "
                     f"{ratio('filter_python', 'filter_bpf')} |")
    if report.get("live"):
        lines += ["", "## Captura ao vivo (loopback em namespace isolado)", "",
                  "Emissor e capturador dividem o mesmo processo Python e o mesmo GIL: os "
                  "números são um piso pessimista. Mediana das repetições; ‘perdidos’ mostra o "
                  "pior caso. No loopback o kernel conta cada pacote na saída e na entrada, "
                  "então o descarte pode superar os perdidos.", "",
                  "| Alvo (pps) | Payload (B) | Buffer | Enviado (pps) | Capturados | "
                  "Perdidos (pior) | Descarte no kernel (pior) | Em ordem |",
                  "|---:|---:|---:|---:|---:|---:|---:|---|"]
        for row in report["live"]:
            runs = row["runs"]
            lines.append(
                f"| {row['target_pps'] or 'máximo'} | {row['payload']} | "
                f"{row['buffer_size'] or 'padrão'} | "
                f"{statistics.median(r['sent_pps'] for r in runs):,.0f} | "
                f"{statistics.median(r['captured'] for r in runs):,.0f}/{runs[0]['sent']} | "
                f"{max(r['missing'] for r in runs)} | {max(r['dropped_by_kernel'] for r in runs)} | "
                f"{'sim' if all(r['in_order'] for r in runs) else 'não'} |")
    if report.get("notes"):
        lines += ["", "## Observações", "", *(f"- {note}" for note in report["notes"])]
    if report["unstable"]:
        lines += ["", "## Medições instáveis (CV > 10%)", "",
                  *(f"- {item}" for item in report["unstable"])]
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--worker", nargs=2, metavar=("OP", "ARQUIVO"), help=argparse.SUPPRESS)
    parser.add_argument("--repeats", type=int, default=7)
    parser.add_argument("--scenario", action="append", choices=SCENARIOS)
    parser.add_argument("--operation", action="append", choices=OPERATIONS)
    parser.add_argument("--live", action="store_true", help="inclui captura ao vivo")
    parser.add_argument("--output", type=Path, help="grava OUTPUT.json e OUTPUT.md")
    args = parser.parse_args()
    if args.repeats < 1:
        parser.error("--repeats deve ser positivo")
    if args.worker:
        print(json.dumps(run_worker(*args.worker, args.repeats)))
        return

    skipped = set()
    if not native_fast.batch_available():
        skipped |= NATIVE
    if not libpcap_available():
        skipped.add("filter_bpf")
    if not shutil.which("tshark"):
        skipped.add("tshark")
    operations = [op for op in args.operation or OPERATIONS if op not in skipped]
    report: dict = {"environment": environment(), "seed": SEED, "repeats": args.repeats,
                    "skipped": sorted(skipped), "scenarios": {}, "unstable": []}
    if skipped:
        print(f"ignorado por falta de dependência: {sorted(skipped)}", file=sys.stderr)
    with tempfile.TemporaryDirectory() as folder:
        for name in args.scenario or SCENARIOS:
            path = Path(folder) / f"{name}.pcap"
            info = write_scenario(name, path)
            results = {}
            for operation in operations:
                print(f"{name}: {operation}", file=sys.stderr)
                results[operation] = measure(operation, path, args.repeats, info)
                if results[operation]["cv"] > 0.10:
                    report["unstable"].append(f"{name}/{operation}: {results[operation]['cv']:.1%}")
            for first, second in EQUIVALENT:
                if first in results and second in results and (
                        results[first]["result"] != results[second]["result"]):
                    raise SystemExit(f"{name}: {first} e {second} divergem; execução inválida")
            report["scenarios"][name] = {**info, "operations": results}
            path.unlink()
    if args.live:
        report["live"] = measure_live(min(args.repeats, 3))
    text = render(report)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        base = str(args.output)
        Path(base + ".json").write_text(
            json.dumps(report, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
        Path(base + ".md").write_text(text, encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()
