"""Entry point for the network scanner."""

import argparse
import errno
import ipaddress
import logging
import os
import socket
import sqlite3
import sys
from collections.abc import Iterator, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from typing import Callable

from CLI.banner import show_banner
from CLI.parser import DEFAULT_CONCURRENCY, parse_args
from discovery.dns import resolve_ipv4
from discovery.result import ScanResult
from discovery.tcp import scan_port
from discovery.udp import scan_udp_port
from fingerprint.OS import OSFingerprint
from knowledge.api import KnowledgeSourceError, fetch_iana_ports
from knowledge.database import KnowledgeDatabase
from knowledge.repository import PortRepository
from network.client import connect_tcp, connect_udp
from network.errors import NetworkError
from network.interactive import interactive_bridge
from network.server import accept_tcp_session, tcp_listener, udp_listener


logger = logging.getLogger(__name__)


Probe = Callable[[str, int, float], ScanResult]
ProbeOutcome = tuple[str, int, ScanResult | Exception]

_FILE_DESCRIPTOR_ERROR = (
    "error: too many open files during scan; reduce --concurrency or increase "
    "the file descriptor limit (ulimit -n)"
)


def _run_probe_jobs(
    probe: Probe,
    jobs: Sequence[tuple[str, int]],
    timeout: float,
    concurrency: int,
) -> Iterator[ProbeOutcome]:
    """Run probes concurrently and yield each outcome in submission order.

    Probe exceptions are returned with their target/port so one unexpected
    worker failure does not discard successful results from the rest of the
    batch. Expected socket errors are converted to ScanResult by the probe
    modules, but file-descriptor exhaustion (EMFILE/ENFILE) is deliberately
    raised by the probes instead of being reported as port state; it must
    reach the caller so it can be surfaced as a scanner condition.
    """
    if not jobs:
        return

    effective_concurrency = (
        DEFAULT_CONCURRENCY
        if concurrency is None or concurrency <= 0
        else concurrency
    )
    workers = max(1, min(effective_concurrency, len(jobs)))
    executor = ThreadPoolExecutor(max_workers=workers)
    try:
        futures = [
            executor.submit(probe, host, port, timeout) for host, port in jobs
        ]
        for (host, port), future in zip(jobs, futures):
            try:
                yield host, port, future.result()
            except Exception as exc:
                yield host, port, exc
    finally:
        if hasattr(executor, "shutdown"):
            try:
                executor.shutdown(wait=False, cancel_futures=True)
            except TypeError:
                pass


def update_knowledge() -> int:
    logger.info("port knowledge update started")
    try:
        entries = fetch_iana_ports()
        with KnowledgeDatabase() as database:
            count = PortRepository(database).replace_iana_entries(entries)
    except (KnowledgeSourceError, OSError, sqlite3.Error, ValueError) as exc:
        logger.error("port knowledge update failed: %s", exc)
        print(f"error: could not update local port knowledge: {exc}", file=sys.stderr)
        return 2

    logger.info("port knowledge update completed: %d records", count)
    print(f"Updated local port knowledge with {count} IANA entries.")
    return 0


def _run_communication(args: argparse.Namespace) -> int:
    """Run one interactive communication mode and translate expected errors."""
    if args.command in {"listen", "udp-listen"}:
        bind_address = ipaddress.IPv4Address(args.bind_address)
        if not bind_address.is_loopback:
            print(
                "warning: binding to a non-loopback address exposes this "
                "listener to the network",
                file=sys.stderr,
            )
    connect_timeout = getattr(args, "connect_timeout", None) or args.timeout
    receive_timeout = getattr(args, "receive_timeout", None) or args.timeout
    try:
        if args.command == "connect":
            with connect_tcp(
                args.host,
                args.port,
                connect_timeout,
                source_address=args.source_address,
                source_port=args.source_port,
            ) as session:
                session.set_timeout(receive_timeout)
                print(
                    f"TCP connected to {session.remote_endpoint}; local {session.local_endpoint}",
                    file=sys.stderr,
                )
                interactive_bridge(session, receive_timeout)
        elif args.command == "listen":
            with tcp_listener(args.bind_address, args.port, connect_timeout) as listener:
                local = listener.getsockname()
                print(
                    f"TCP listener on {local[0]}:{local[1]}; waiting for one client",
                    file=sys.stderr,
                )
                with accept_tcp_session(listener, receive_timeout) as session:
                    print(f"TCP client {session.remote_endpoint}", file=sys.stderr)
                    interactive_bridge(session, receive_timeout)
        elif args.command == "udp-connect":
            with connect_udp(
                args.host,
                args.port,
                receive_timeout,
                source_address=args.source_address,
                source_port=args.source_port,
            ) as session:
                print(
                    f"UDP peer selected: {session.remote_endpoint}; local {session.local_endpoint} "
                    "(UDP has no connection handshake)",
                    file=sys.stderr,
                )
                interactive_bridge(session, receive_timeout)
        elif args.command == "udp-listen":
            with udp_listener(args.bind_address, args.port, receive_timeout) as session:
                print(
                    f"UDP listener on {session.local_endpoint[0]}:{session.local_endpoint[1]}",
                    file=sys.stderr,
                )
                interactive_bridge(session, receive_timeout)
        else:
            print(f"error: unsupported communication command {args.command}", file=sys.stderr)
            return 2
    except KeyboardInterrupt:
        print("\ncommunication interrupted", file=sys.stderr)
        return 130
    except NetworkError as exc:
        print(f"network error: {exc}", file=sys.stderr)
        return 1
    return 0


def main() -> int:
    args = parse_args()
    logging.basicConfig(
        level=logging.INFO if getattr(args, "verbose", False) else logging.WARNING,
        format="%(levelname)s: %(message)s",
    )
    command = getattr(args, "command", None)
    show_banner(stream=sys.stderr if command else None)
    if command is not None:
        logger.info("starting network communication command %s", command)
        return _run_communication(args)
    if args.update_knowledge:
        return update_knowledge()

    if args.port is not None:
        ports = (args.port,)
    else:
        try:
            with KnowledgeDatabase() as database:
                repository = PortRepository(database)
                profiles = repository.get_profiles()
                if args.profile not in profiles:
                    available = ", ".join(profiles)
                    print(
                        f"error: unknown profile {args.profile!r}; available profiles: {available}",
                        file=sys.stderr,
                    )
                    return 2
                ports = repository.get_ports(args.profile, args.mode)
        except (OSError, sqlite3.Error, ValueError) as exc:
            print(f"error: could not read local port knowledge: {exc}", file=sys.stderr)
            return 2

        if not ports:
            print(
                f"error: profile {args.profile!r} has no ports for {args.mode}",
                file=sys.stderr,
            )
            return 2
        logger.info(
            "using local port knowledge profile %s (%d %s ports)",
            args.profile,
            len(ports),
            args.mode,
        )

    try:
        addresses = resolve_ipv4(args.target)
    except (socket.gaierror, OSError) as exc:
        print(f"error: could not resolve {args.target}: {exc}", file=sys.stderr)
        return 2

    probe = scan_port if args.mode == "tcp" else scan_udp_port

    jobs = [(address, port) for address in addresses for port in ports]
    probe_failed = False
    concurrency = getattr(args, "concurrency", DEFAULT_CONCURRENCY)
    try:
        for address, port, outcome in _run_probe_jobs(
            probe, jobs, args.timeout, concurrency
        ):
            if isinstance(outcome, Exception):
                if isinstance(outcome, OSError) and outcome.errno in {
                    errno.EMFILE,
                    errno.ENFILE,
                }:
                    print(_FILE_DESCRIPTOR_ERROR, file=sys.stderr)
                    return 1
                probe_failed = True
                print(
                    f"error: {args.mode.upper()}/{port} probe worker failed "
                    f"for {address}: {type(outcome).__name__}: {outcome}",
                    file=sys.stderr,
                )
                continue

            result = replace(outcome, target=args.target)
            print(
                f"{result.protocol.upper()}/{result.port}: "
                f"{result.state} ({result.host})",
                end="",
            )
            if result.target != result.host:
                print(f" [target: {result.target}]")
            else:
                print()
            if args.verbose:
                if result.reason:
                    print(f"  reason: {result.reason}")
                if result.detail:
                    print(f"  detail: {result.detail}")
    except OSError as exc:
        if exc.errno not in {errno.EMFILE, errno.ENFILE}:
            raise
        print(_FILE_DESCRIPTOR_ERROR, file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nscan interrupted", file=sys.stderr, flush=True)
        os._exit(130)
    if getattr(args, "os_fingerprint", False):
        # Existing TCP/UDP probes expose port states only, not OS fingerprint
        # signals. Keep the result explicitly unknown until a collector exists.
        assessments = (OSFingerprint(target=address) for address in addresses)
        for assessment in assessments:
            print(
                f"OS fingerprint ({assessment.target}): unknown "
                "(no OS-specific evidence collected by current probes)"
            )
    return 1 if probe_failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
