"""Shared execution primitives for CLI command handlers.

Extracted from the former monolithic ``main.py`` so command handlers can be
split into individual modules without duplicating the concurrency helpers,
the terminal-escape table or the file-descriptor guidance (EVO-015 Etapa I).

The helpers keep the original contracts:

- worker exceptions are yielded with their item, so one unexpected failure
  never discards the successful results of the batch;
- results are yielded in submission order (deterministic output);
- EMFILE/ENFILE stay the responsibility of the probe/handler layer, because
  they describe the scanner, not the target (AGENTS.md §14).
"""

from __future__ import annotations

from collections.abc import Callable, Iterator, Sequence
from concurrent.futures import ThreadPoolExecutor
from typing import TypeVar

from discovery.hosts import HostResult, discover_host
from discovery.result import ScanResult


T = TypeVar("T")
R = TypeVar("R")

Probe = Callable[[str, int, float], ScanResult]
ProbeOutcome = tuple[str, int, ScanResult | Exception]

FILE_DESCRIPTOR_ERROR = (
    "error: too many open files during scan; reduce --concurrency or increase "
    "the file descriptor limit (ulimit -n)"
)

# Service names and descriptions can come from an external registry (IANA).
# Escape control characters so they cannot inject ANSI sequences or new lines
# into the operator's terminal (SEC3-001).
_TERMINAL_ESCAPES = {
    code: "\\x" + format(code, "02x")
    for code in (*range(0x20), 0x7F, *range(0x80, 0xA0))
}


def safe_terminal_text(value: str) -> str:
    """Escape control characters so untrusted text cannot move the cursor."""
    return value.translate(_TERMINAL_ESCAPES)


def run_ordered_jobs(
    run: Callable[[T], R],
    items: Sequence[T],
    concurrency: int,
) -> Iterator[tuple[T, R | Exception]]:
    """Run ``run(item)`` concurrently, yielding outcomes in submission order.

    Worker exceptions are returned with their item so one unexpected failure
    does not discard the successful results of the rest of the batch. The
    number of workers never exceeds the number of pending items.
    """
    if not items:
        return

    from CLI.parser import DEFAULT_CONCURRENCY

    effective_concurrency = (
        DEFAULT_CONCURRENCY
        if concurrency is None or concurrency <= 0
        else concurrency
    )
    workers = max(1, min(effective_concurrency, len(items)))
    executor = ThreadPoolExecutor(max_workers=workers)
    try:
        futures = [executor.submit(run, item) for item in items]
        for item, future in zip(items, futures):
            try:
                yield item, future.result()
            except Exception as exc:
                yield item, exc
    finally:
        if hasattr(executor, "shutdown"):
            try:
                executor.shutdown(wait=False, cancel_futures=True)
            except TypeError:
                pass


def run_probe_jobs(
    probe: Probe,
    jobs: Sequence[tuple[str, int]],
    timeout: float,
    concurrency: int,
) -> Iterator[ProbeOutcome]:
    """Run probes concurrently and yield each outcome in submission order."""
    job_list = tuple(jobs)

    def run(job: tuple[str, int]) -> ScanResult:
        host, port = job
        return probe(host, port, timeout)

    for job, outcome in run_ordered_jobs(run, job_list, concurrency):
        host, port = job
        yield host, port, outcome


def run_host_jobs(
    hosts: Sequence[str],
    ports: tuple[int, ...],
    timeout: float,
    concurrency: int,
) -> Iterator[tuple[str, HostResult | Exception]]:
    """Run host discovery concurrently, yielding each host and its outcome."""

    def run(host: str) -> HostResult:
        return discover_host(host, ports, timeout)

    return run_ordered_jobs(run, tuple(hosts), concurrency)
