"""Handler do comando ``http`` (EVO-015 Etapa I)."""

from __future__ import annotations

from fingerprint.http import DEFAULT_HTTP_PORTS
from CLI.engine import FILE_DESCRIPTOR_ERROR
from CLI.output import HTTP_FIELDS, OutputFormat
import argparse
import errno
from CLI.output import http_row
import ipaddress
from fingerprint.http import observe_http
import os
from CLI.output import render_rows
from discovery.dns import resolve_ipv4
from CLI.engine import run_ordered_jobs
from CLI.engine import safe_terminal_text
import socket
import sys




def _print_http_summary(observed: int, total: int) -> None:
    print(
        f"{observed} HTTP response(s) observed out of {total} probed",
        file=sys.stderr,
    )




def _http_server_hostname(target: str) -> str | None:
    """Use the requested hostname for Host/SNI; an IPv4 literal gets no SNI."""
    try:
        ipaddress.ip_address(target)
    except ValueError:
        return target
    return None




def run_http(args: argparse.Namespace) -> int:
    """Send one HEAD request per port and report the observed response head."""
    try:
        addresses = resolve_ipv4(args.target)
    except (socket.gaierror, OSError) as exc:
        print(f"error: could not resolve {args.target}: {exc}", file=sys.stderr)
        return 2

    if not addresses:
        print(f"error: no IPv4 addresses for {args.target}", file=sys.stderr)
        return 2

    ports = args.ports
    if ports is None:
        ports = (
            (DEFAULT_HTTP_PORTS[1],)
            if args.scheme == "https"
            else (DEFAULT_HTTP_PORTS[0],)
        )

    server_hostname = _http_server_hostname(args.target)
    scheme = args.scheme
    jobs = [(address, port) for address in addresses for port in ports]
    observed = 0
    worker_failed = False
    output_format: OutputFormat = getattr(args, "format", "text")
    rows: list[dict[str, object]] | None = [] if output_format != "text" else None
    try:
        for job, outcome in run_ordered_jobs(
            lambda item: observe_http(
                item[0],
                item[1],
                tls=scheme == "https",
                path=args.path,
                timeout=args.timeout,
                server_hostname=server_hostname,
            ),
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
                    _print_http_summary(observed, len(jobs))
                    return 1
                worker_failed = True
                print(
                    f"error: HTTP probe failed for {host}:{port}: "
                    f"{type(outcome).__name__}: {outcome}",
                    file=sys.stderr,
                )
                continue

            if outcome.state == "observed":
                observed += 1
            if rows is not None:
                rows.append(http_row(outcome))
                continue
            if outcome.state == "observed":
                status = f"{outcome.status_code}"
                if outcome.reason:
                    status += f" {outcome.reason}"
                label = status
            else:
                label = outcome.state
            evidence = "; ".join(item.observation for item in outcome.evidence)
            # An observed HTTPS response must not read as an authenticated one
            # (SEC5-001): the marker is shown even without --verbose.
            trust_note = (
                " [cert not validated]"
                if outcome.scheme == "https" and outcome.state == "observed"
                else ""
            )
            print(
                f"{scheme.upper()}/{port}: {label} ({host}) - "
                f"{safe_terminal_text(evidence)}{trust_note}",
                flush=True,
            )
            if getattr(args, "verbose", False):
                for name, value in outcome.headers:
                    print(
                        f"  header: {safe_terminal_text(name)}: "
                        f"{safe_terminal_text(value)}",
                        flush=True,
                    )
                if outcome.tls is not None:
                    tls = outcome.tls
                    fingerprint = tls.certificate_sha256 or "no certificate"
                    print(
                        f"  tls (observed, not validated): "
                        f"{safe_terminal_text(tls.version)}; "
                        f"cipher {safe_terminal_text(tls.cipher)}; "
                        f"sha256 {safe_terminal_text(fingerprint)}",
                        flush=True,
                    )
                for limitation in outcome.limitations:
                    print(
                        f"  limitation: {safe_terminal_text(limitation)}",
                        flush=True,
                    )
    except OSError as exc:
        if exc.errno not in {errno.EMFILE, errno.ENFILE}:
            raise
        print(FILE_DESCRIPTOR_ERROR, file=sys.stderr)
        _print_http_summary(observed, len(jobs))
        return 1
    except KeyboardInterrupt:
        print("\nHTTP observation interrupted", file=sys.stderr, flush=True)
        os._exit(130)

    if rows is not None:
        print(render_rows(rows, HTTP_FIELDS, output_format))
    _print_http_summary(observed, len(jobs))
    return 1 if worker_failed else 0
