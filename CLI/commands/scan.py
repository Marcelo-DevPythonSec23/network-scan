"""Handler do fluxo de varredura ``scan`` (EVO-015 Etapa I).

Extraido do antigo ``main.py`` monolitico. Executa a varredura TCP/UDP dos
alvos resolvidos usando o perfil de portas local, mantendo o mesmo contrato
de entrada (``argparse.Namespace``) e saida (codigo de retorno 0/1/2),
mensagens, ordem de apresentacao e formatos text/json/csv.
"""

from __future__ import annotations

import argparse
import errno
import os
import socket
import sqlite3
import sys
from dataclasses import replace

from CLI.engine import (
    FILE_DESCRIPTOR_ERROR,
    run_probe_jobs,
    safe_terminal_text,
)
from CLI.output import SCAN_FIELDS, OutputFormat, render_rows, scan_row
from CLI.parser import DEFAULT_CONCURRENCY
from discovery.dns import resolve_ipv4
from discovery.tcp import scan_port
from discovery.udp import scan_udp_port
from fingerprint.os_fingerprint import assess_os
from knowledge.database import KnowledgeDatabase
from knowledge.repository import PortRepository

import logging

logger = logging.getLogger(__name__)


def run_scan(args: argparse.Namespace) -> int:
    ports: tuple[int, ...]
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
    output_format: OutputFormat = getattr(args, "format", "text")
    rows: list[dict[str, object]] | None = [] if output_format != "text" else None
    try:
        for address, port, outcome in run_probe_jobs(
            probe, jobs, args.timeout, concurrency
        ):
            if isinstance(outcome, Exception):
                if isinstance(outcome, OSError) and outcome.errno in {
                    errno.EMFILE,
                    errno.ENFILE,
                }:
                    print(FILE_DESCRIPTOR_ERROR, file=sys.stderr)
                    return 1
                probe_failed = True
                print(
                    f"error: {args.mode.upper()}/{port} probe worker failed "
                    f"for {address}: {type(outcome).__name__}: {outcome}",
                    file=sys.stderr,
                )
                continue

            result = replace(outcome, target=args.target)
            if rows is not None:
                rows.append(scan_row(result))
                continue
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
                    print(
                        f"  detail: {safe_terminal_text(result.detail)}"
                    )
    except OSError as exc:
        if exc.errno not in {errno.EMFILE, errno.ENFILE}:
            raise
        print(FILE_DESCRIPTOR_ERROR, file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nscan interrupted", file=sys.stderr, flush=True)
        os._exit(130)
    if rows is not None:
        print(render_rows(rows, SCAN_FIELDS, output_format))
    if getattr(args, "os_fingerprint", False):
        # Passive TCP fingerprint: one connect per resolved address, reading only
        # whatever banner the server volunteers. No raw packets, no privileges.
        os_port = args.port if args.port is not None else 80
        for address in addresses:
            try:
                assessment = assess_os(address, os_port, args.timeout)
            except OSError as exc:
                if exc.errno not in {errno.EMFILE, errno.ENFILE}:
                    raise
                print(FILE_DESCRIPTOR_ERROR, file=sys.stderr)
                return 1
            family = f" {assessment.family}" if assessment.family else ""
            name = f" ({assessment.name})" if assessment.name else ""
            confidence = (
                f" confidence={assessment.confidence:g}"
                if assessment.confidence is not None
                else ""
            )
            evidence = "; ".join(item.observation for item in assessment.evidence)
            print(
                f"OS fingerprint ({assessment.target}): {assessment.status}"
                f"{family}{name}{confidence} - "
                f"{safe_terminal_text(evidence)}"
            )
    return 1 if probe_failed else 0
