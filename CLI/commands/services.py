"""Handler do comando ``services`` (EVO-015 Etapa I)."""

from __future__ import annotations

from CLI.engine import FILE_DESCRIPTOR_ERROR
from CLI.output import SERVICE_FIELDS, OutputFormat
import argparse
import errno
from fingerprint.service import identify_service
import os
from CLI.output import render_rows
from discovery.dns import resolve_ipv4
from CLI.engine import run_ordered_jobs
from CLI.engine import safe_terminal_text
from CLI.output import service_row
import socket
import sys




def _print_service_summary(identified: int, total: int) -> None:
    print(
        f"{identified} service(s) identified out of {total} probed",
        file=sys.stderr,
    )




def run_services(args: argparse.Namespace) -> int:
    """Identify TCP services from passive banners and report their evidence."""
    try:
        addresses = resolve_ipv4(args.target)
    except (socket.gaierror, OSError) as exc:
        print(f"error: could not resolve {args.target}: {exc}", file=sys.stderr)
        return 2

    if not addresses:
        print(f"error: no IPv4 addresses for {args.target}", file=sys.stderr)
        return 2

    jobs = [(address, port) for address in addresses for port in args.ports]
    identified = 0
    worker_failed = False
    output_format: OutputFormat = getattr(args, "format", "text")
    rows: list[dict[str, object]] | None = [] if output_format != "text" else None
    try:
        for job, outcome in run_ordered_jobs(
            lambda item: identify_service(item[0], item[1], args.timeout),
            jobs,
            args.concurrency,
        ):
            host, port = job
            if isinstance(outcome, Exception):
                if isinstance(outcome, OSError) and outcome.errno in {
                    errno.EMFILE,
                    errno.ENFILE,
                }:
                    print(FILE_DESCRIPTOR_ERROR, file=sys.stderr)
                    _print_service_summary(identified, len(jobs))
                    return 1
                worker_failed = True
                print(
                    f"error: service probe failed for {host}:{port}: "
                    f"{type(outcome).__name__}: {outcome}",
                    file=sys.stderr,
                )
                continue

            if outcome.state == "identified":
                identified += 1
            if rows is not None:
                rows.append(service_row(outcome))
                continue
            if outcome.state == "identified":
                label = f"{outcome.service} ({outcome.confidence} confidence)"
            else:
                label = outcome.state
            evidence = "; ".join(item.observation for item in outcome.evidence)
            print(
                f"TCP/{port}: {label} ({host}) - "
                f"{safe_terminal_text(evidence)}",
                flush=True,
            )
            if getattr(args, "verbose", False):
                for limitation in outcome.limitations:
                    print(
                        f"  limitation: {safe_terminal_text(limitation)}",
                        flush=True,
                    )
    except OSError as exc:
        if exc.errno not in {errno.EMFILE, errno.ENFILE}:
            raise
        print(FILE_DESCRIPTOR_ERROR, file=sys.stderr)
        _print_service_summary(identified, len(jobs))
        return 1
    except KeyboardInterrupt:
        print("\nservice identification interrupted", file=sys.stderr, flush=True)
        os._exit(130)

    if rows is not None:
        print(render_rows(rows, SERVICE_FIELDS, output_format))
    _print_service_summary(identified, len(jobs))
    return 1 if worker_failed else 0
