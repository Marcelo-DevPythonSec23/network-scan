"""Coletor externo: amostra um processo por ``/proc``, sem executar código nele."""

from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path

_TICK = os.sysconf("SC_CLK_TCK")


def sample_process(pid: int) -> list[tuple[str, float, str]]:
    """``(métrica, valor, unidade)``; lista vazia se o processo já terminou."""
    base = Path(f"/proc/{pid}")
    try:
        status = dict(line.split(":", 1) for line in
                      (base / "status").read_text().splitlines() if ":" in line)
        fields = (base / "stat").read_text().rsplit(")", 1)[1].split()
        descriptors = len(os.listdir(base / "fd"))
    except (OSError, ValueError, IndexError):
        return []
    if "VmRSS" not in status:  # zumbi
        return []
    return [
        ("process.rss", int(status["VmRSS"].split()[0]) * 1024, "bytes"),
        ("process.vms", int(status["VmSize"].split()[0]) * 1024, "bytes"),
        ("process.threads", int(status["Threads"]), "count"),
        ("process.fds", descriptors, "count"),
        ("process.cpu_time", (int(fields[11]) + int(fields[12])) / _TICK, "s"),
    ]


class Collector:
    """Grava amostras brutas em JSONL até ``stop``; nada é agregado nem descartado."""

    def __init__(self, pid: int, path: Path, run_id: str, interval: float = 0.1) -> None:
        self._pid, self._run_id, self._interval = pid, run_id, interval
        self._done = threading.Event()
        self._handle = open(path, "x", encoding="utf-8")
        self.count = 0
        self._thread = threading.Thread(target=self._loop, daemon=True)
        if interval > 0:
            self._thread.start()

    def _loop(self) -> None:
        while True:
            stamp = time.monotonic_ns()
            for metric, value, unit in sample_process(self._pid):
                self._handle.write(json.dumps({
                    "run_id": self._run_id, "t_monotonic_ns": stamp, "metric": metric,
                    "value": value, "unit": unit, "source": "/proc/<pid>"}) + "\n")
                self.count += 1
            if self._done.wait(self._interval):
                return

    def stop(self) -> None:
        self._done.set()
        if self._thread.is_alive():
            self._thread.join()
        self._handle.close()
