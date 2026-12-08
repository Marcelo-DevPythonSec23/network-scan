"""Handler do comando ``discover`` (EVO-015 Etapa I).

Movido do antigo ``main.py`` monolítico; contrato e saida preservados.
"""
from CLI.output import HOST_FIELDS
import argparse
import errno
from discovery.hosts import expand_target
from CLI.output import host_row
import os
from CLI.output import render_rows
import socket
import sys
from CLI.engine import FILE_DESCRIPTOR_ERROR
from CLI.engine import run_host_jobs
from CLI.engine import run_ordered_jobs
from CLI.engine import run_probe_jobs
from CLI.engine import safe_terminal_text




def _print_discovery_summary(up_hosts: int, total: int) -> None:
    print(f"{up_hosts} host(s) up out of {total} scanned", file=sys.stderr)




def run_discovery(args: argparse.Namespace) -> int:
    """Discover reachable IPv4 hosts and report only observed evidence."""
    try:
        hosts = expand_target(args.target)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except (socket.gaierror, OSError) as exc:
        print(f"error: could not resolve {args.target}: {exc}", file=sys.stderr)
        return 2

    if not hosts:
        print(f"error: no hosts to scan for {args.target}", file=sys.stderr)
        return 2

    up_hosts = 0
    worker_failed = False
    output_format = getattr(args, "format", "text")
    rows: list[dict[str, object]] | None = [] if output_format != "text" else None
    try:
        for host, outcome in run_host_jobs(
            hosts, tuple(args.ports), args.timeout, args.concurrency
        ):
            if isinstance(outcome, Exception):
                if isinstance(outcome, OSError) and outcome.errno in {
                    errno.EMFILE,
                    errno.ENFILE,
                }:
                    print(FILE_DESCRIPTOR_ERROR, file=sys.stderr)
                    _print_discovery_summary(up_hosts, len(hosts))
                    return 1
                worker_failed = True
                print(
                    f"error: discovery worker failed for {host}: "
                    f"{type(outcome).__name__}: {outcome}",
                    file=sys.stderr,
                )
                continue

            if outcome.state == "up":
                up_hosts += 1
            if rows is not None:
                rows.append(host_row(outcome))
            elif outcome.state == "up":
                print(
                    f"{host} up ({safe_terminal_text(outcome.evidence)})",
                    flush=True,
                )
            elif getattr(args, "verbose", False):
                print(
                    f"{host} unresponsive ({safe_terminal_text(outcome.evidence)})",
                    flush=True,
                )
    except OSError as exc:
        if exc.errno not in {errno.EMFILE, errno.ENFILE}:
            raise
        print(FILE_DESCRIPTOR_ERROR, file=sys.stderr)
        _print_discovery_summary(up_hosts, len(hosts))
        return 1
    except KeyboardInterrupt:
        print("\nhost discovery interrupted", file=sys.stderr, flush=True)
        os._exit(130)

    if rows is not None:
        print(render_rows(rows, HOST_FIELDS, output_format))
    _print_discovery_summary(up_hosts, len(hosts))
    return 1 if worker_failed else 0
