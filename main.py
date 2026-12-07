"""Entry point for the network scanner."""

import argparse
import errno
import ipaddress
import json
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
from CLI.output import (
    HOST_FIELDS,
    HTTP_FIELDS,
    SCAN_FIELDS,
    SERVICE_FIELDS,
    host_row,
    http_row,
    render_rows,
    scan_row,
    service_row,
)
from CLI.parser import DEFAULT_CONCURRENCY, parse_args
from discovery.dns import resolve_ipv4
from discovery.hosts import discover_host, expand_target
from discovery.result import ScanResult
from discovery.tcp import scan_port
from discovery.udp import scan_udp_port
from fingerprint.OS import OSFingerprint
from fingerprint.http import DEFAULT_HTTP_PORTS, observe_http
from fingerprint.os_fingerprint import assess_os
from fingerprint.service import identify_service
from topology.collector import collect_from_discovery, collect_from_scan
from topology.collector import collect_from_services, collect_from_os_fingerprint
from topology.graph import TopologyGraph
from models.asset import Asset
from assessment.finding import Finding, FindingSeverity
from assessment.security import assess_security
from plugins.engine import PluginEngine, PluginExecutionError, PluginPermissionError
from plugins.registry import registry as plugin_registry
from vuln.vulnerability import Vulnerability, VulnSeverity
from vuln.checks import assess_vulnerabilities
from reporting.inventory import AssetInventory, generate_inventory_report
from reporting.report import TechnicalReport, generate_report
from traffic.pcap import read_pcap, PcapReadError
from traffic.decoders import decode_packet
from traffic.filters import (
    filter_by_host,
    filter_by_port,
    filter_by_protocol,
    filter_by_timestamp,
    summarize_packets,
)
from traffic.capture import start_live_capture, PrivilegeError, is_capture_available
from knowledge.api import KnowledgeSourceError, fetch_iana_ports
from knowledge.database import KnowledgeDatabase, builtin_profile_names
from knowledge.vuln_repository import (
    VulnerabilityNotFoundError,
    VulnerabilityRepository,
)
from knowledge.vuln_seed import build_seed_vulnerabilities
from knowledge.repository import (
    BuiltinProfileError,
    PortRepository,
    ProfileNotFoundError,
)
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

# Service names and descriptions can come from an external registry (IANA).
# Escape control characters so they cannot inject ANSI sequences or new lines
# into the operator's terminal (SEC3-001).
_TERMINAL_ESCAPES = {
    code: f"\\x{code:02x}"
    for code in (*range(0x20), 0x7F, *range(0x80, 0xA0))
}


def _safe_terminal_text(value: str) -> str:
    return value.translate(_TERMINAL_ESCAPES)


def _run_ordered_jobs(
    run: Callable[[object], object],
    items: Sequence[object],
    concurrency: int,
) -> Iterator[tuple[object, object]]:
    """Run ``run(item)`` concurrently, yielding outcomes in submission order.

    Worker exceptions are returned with their item so one unexpected failure
    does not discard the successful results of the rest of the batch. The
    number of workers never exceeds the number of pending items.
    """
    if not items:
        return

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


def _run_probe_jobs(
    probe: Probe,
    jobs: Sequence[tuple[str, int]],
    timeout: float,
    concurrency: int,
) -> Iterator[ProbeOutcome]:
    """Run probes concurrently and yield each outcome in submission order.

    Expected socket errors are converted to ScanResult by the probe modules,
    but file-descriptor exhaustion (EMFILE/ENFILE) is deliberately raised by
    the probes instead of being reported as port state; it must reach the
    caller so it can be surfaced as a scanner condition.
    """
    job_list = tuple(jobs)

    def run(job: object) -> ScanResult:
        host, port = job  # type: ignore[misc]
        return probe(host, port, timeout)

    for job, outcome in _run_ordered_jobs(run, job_list, concurrency):
        host, port = job  # type: ignore[misc]
        yield host, port, outcome


def _run_host_jobs(
    hosts: Sequence[str],
    ports: tuple[int, ...],
    timeout: float,
    concurrency: int,
) -> Iterator[tuple[str, object]]:
    """Run host discovery concurrently, yielding each host and its outcome."""

    def run(host: object) -> object:
        return discover_host(str(host), ports, timeout)

    return _run_ordered_jobs(run, tuple(hosts), concurrency)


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


def _print_discovery_summary(up_hosts: int, total: int) -> None:
    print(f"{up_hosts} host(s) up out of {total} scanned", file=sys.stderr)


def _run_discovery(args: argparse.Namespace) -> int:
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
        for host, outcome in _run_host_jobs(
            hosts, tuple(args.ports), args.timeout, args.concurrency
        ):
            if isinstance(outcome, Exception):
                if isinstance(outcome, OSError) and outcome.errno in {
                    errno.EMFILE,
                    errno.ENFILE,
                }:
                    print(_FILE_DESCRIPTOR_ERROR, file=sys.stderr)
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
                    f"{host} up ({_safe_terminal_text(outcome.evidence)})",
                    flush=True,
                )
            elif getattr(args, "verbose", False):
                print(
                    f"{host} unresponsive ({_safe_terminal_text(outcome.evidence)})",
                    flush=True,
                )
    except OSError as exc:
        if exc.errno not in {errno.EMFILE, errno.ENFILE}:
            raise
        print(_FILE_DESCRIPTOR_ERROR, file=sys.stderr)
        _print_discovery_summary(up_hosts, len(hosts))
        return 1
    except KeyboardInterrupt:
        print("\nhost discovery interrupted", file=sys.stderr, flush=True)
        os._exit(130)

    if rows is not None:
        print(render_rows(rows, HOST_FIELDS, output_format))
    _print_discovery_summary(up_hosts, len(hosts))
    return 1 if worker_failed else 0


def _print_unknown_profile(name: str) -> int:
    print(f"error: unknown profile {name!r}", file=sys.stderr)
    return 2


def _print_service_summary(identified: int, total: int) -> None:
    print(
        f"{identified} service(s) identified out of {total} probed",
        file=sys.stderr,
    )


def _run_services(args: argparse.Namespace) -> int:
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
    output_format = getattr(args, "format", "text")
    rows: list[dict[str, object]] | None = [] if output_format != "text" else None
    try:
        for job, outcome in _run_ordered_jobs(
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
                    print(_FILE_DESCRIPTOR_ERROR, file=sys.stderr)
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
                f"{_safe_terminal_text(evidence)}",
                flush=True,
            )
            if getattr(args, "verbose", False):
                for limitation in outcome.limitations:
                    print(
                        f"  limitation: {_safe_terminal_text(limitation)}",
                        flush=True,
                    )
    except OSError as exc:
        if exc.errno not in {errno.EMFILE, errno.ENFILE}:
            raise
        print(_FILE_DESCRIPTOR_ERROR, file=sys.stderr)
        _print_service_summary(identified, len(jobs))
        return 1
    except KeyboardInterrupt:
        print("\nservice identification interrupted", file=sys.stderr, flush=True)
        os._exit(130)

    if rows is not None:
        print(render_rows(rows, SERVICE_FIELDS, output_format))
    _print_service_summary(identified, len(jobs))
    return 1 if worker_failed else 0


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


def _run_http(args: argparse.Namespace) -> int:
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
    output_format = getattr(args, "format", "text")
    rows: list[dict[str, object]] | None = [] if output_format != "text" else None
    try:
        for job, outcome in _run_ordered_jobs(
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
                    print(_FILE_DESCRIPTOR_ERROR, file=sys.stderr)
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
                f"{_safe_terminal_text(evidence)}{trust_note}",
                flush=True,
            )
            if getattr(args, "verbose", False):
                for name, value in outcome.headers:
                    print(
                        f"  header: {_safe_terminal_text(name)}: "
                        f"{_safe_terminal_text(value)}",
                        flush=True,
                    )
                if outcome.tls is not None:
                    tls = outcome.tls
                    fingerprint = tls.certificate_sha256 or "no certificate"
                    print(
                        f"  tls (observed, not validated): "
                        f"{_safe_terminal_text(tls.version)}; "
                        f"cipher {_safe_terminal_text(tls.cipher)}; "
                        f"sha256 {_safe_terminal_text(fingerprint)}",
                        flush=True,
                    )
                for limitation in outcome.limitations:
                    print(
                        f"  limitation: {_safe_terminal_text(limitation)}",
                        flush=True,
                    )
    except OSError as exc:
        if exc.errno not in {errno.EMFILE, errno.ENFILE}:
            raise
        print(_FILE_DESCRIPTOR_ERROR, file=sys.stderr)
        _print_http_summary(observed, len(jobs))
        return 1
    except KeyboardInterrupt:
        print("\nHTTP observation interrupted", file=sys.stderr, flush=True)
        os._exit(130)

    if rows is not None:
        print(render_rows(rows, HTTP_FIELDS, output_format))
    _print_http_summary(observed, len(jobs))
    return 1 if worker_failed else 0


def _print_topology_summary(graph: TopologyGraph) -> None:
    print(
        f"Topology: {graph.asset_count()} asset(s), "
        f"{graph.relationship_count()} relationship(s)",
        file=sys.stderr,
    )


def _run_topology(args: argparse.Namespace) -> int:
    """Build and show a network topology graph from correlated results."""
    try:
        addresses = resolve_ipv4(args.target)
    except (socket.gaierror, OSError) as exc:
        print(f"error: could not resolve {args.target}: {exc}", file=sys.stderr)
        return 2

    if not addresses:
        print(f"error: no IPv4 addresses for {args.target}", file=sys.stderr)
        return 2

    # Portas a usar: explicitas ou do perfil default.
    ports = args.ports
    if ports is None:
        try:
            with KnowledgeDatabase() as database:
                repository = PortRepository(database)
                profiles = repository.get_profiles()
                if "default" not in profiles:
                    print(
                        "error: default profile not available in local knowledge",
                        file=sys.stderr,
                    )
                    return 2
                ports = tuple(repository.get_ports("default", "tcp"))
        except (OSError, sqlite3.Error, ValueError) as exc:
            print(f"error: could not read local port knowledge: {exc}", file=sys.stderr)
            return 2

    if not ports:
        print("error: no ports to probe for topology", file=sys.stderr)
        return 2

    graph = TopologyGraph()
    worker_failed = False

    # --- Descoberta de hosts -----------------------------------------
    try:
        for host, outcome in _run_host_jobs(
            addresses, tuple(ports), args.timeout, args.concurrency
        ):
            if isinstance(outcome, Exception):
                if isinstance(outcome, OSError) and outcome.errno in {
                    errno.EMFILE,
                    errno.ENFILE,
                }:
                    print(_FILE_DESCRIPTOR_ERROR, file=sys.stderr)
                    _print_topology_summary(graph)
                    return 1
                worker_failed = True
                print(
                    f"error: topology discovery failed for {host}: "
                    f"{type(outcome).__name__}: {outcome}",
                    file=sys.stderr,
                )
                continue
            graph = collect_from_discovery(graph, [(host, outcome)])
    except OSError as exc:
        if exc.errno not in {errno.EMFILE, errno.ENFILE}:
            raise
        print(_FILE_DESCRIPTOR_ERROR, file=sys.stderr)
        _print_topology_summary(graph)
        return 1

    # --- Varredura de portas nos hosts alcançáveis -------------------
    reachable = [
        (host, outcome) for host, outcome in _run_host_jobs(
            addresses, tuple(ports), args.timeout, args.concurrency
        )
        if not isinstance(outcome, Exception) and outcome.state == "up"
    ]
    # Re-executar jobs apenas para montar a lista de resultados de scan
    # (o _run_host_jobs já foi consumido acima; re-fazemos de forma simples).
    scan_results: list[tuple[str, int, ScanResult]] = []
    for host, _ in reachable:
        for port in ports:
            try:
                result = scan_port(host, port, args.timeout)
                scan_results.append((host, port, result))
            except OSError as exc:
                if exc.errno in {errno.EMFILE, errno.ENFILE}:
                    print(_FILE_DESCRIPTOR_ERROR, file=sys.stderr)
                    _print_topology_summary(graph)
                    return 1
                worker_failed = True

    if scan_results:
        graph = collect_from_scan(graph, scan_results)

    # --- Identificação de serviços (opcional) ------------------------
    if args.include_services:
        service_jobs = [
            (host, port) for host, _ in reachable for port in ports
        ]
        service_identifications: list[tuple[str, int, ServiceIdentification]] = []
        try:
            for job, outcome in _run_ordered_jobs(
                lambda item: identify_service(item[0], item[1], args.timeout),
                service_jobs,
                args.concurrency,
            ):
                host, port = job
                if isinstance(outcome, Exception):
                    if isinstance(outcome, OSError) and outcome.errno in {
                        errno.EMFILE,
                        errno.ENFILE,
                    }:
                        print(_FILE_DESCRIPTOR_ERROR, file=sys.stderr)
                        _print_topology_summary(graph)
                        return 1
                    worker_failed = True
                    continue
                service_identifications.append((host, port, outcome))
        except OSError as exc:
            if exc.errno not in {errno.EMFILE, errno.ENFILE}:
                raise
            print(_FILE_DESCRIPTOR_ERROR, file=sys.stderr)
            _print_topology_summary(graph)
            return 1

        if service_identifications:
            graph = collect_from_services(graph, service_identifications)

    # --- Fingerprint de SO (opcional) --------------------------------
    if args.include_os_fingerprint:
        os_assessments: list[tuple[str, OSFingerprint]] = []
        os_port = ports[0] if ports else 80
        for address in addresses:
            try:
                assessment = assess_os(address, os_port, args.timeout)
                os_assessments.append((address, assessment))
            except OSError as exc:
                if exc.errno in {errno.EMFILE, errno.ENFILE}:
                    print(_FILE_DESCRIPTOR_ERROR, file=sys.stderr)
                    _print_topology_summary(graph)
                    return 1
                worker_failed = True

        if os_assessments:
            graph = collect_from_os_fingerprint(graph, os_assessments)

    # --- Saída -------------------------------------------------------
    output_format = getattr(args, "format", "text")
    if output_format == "json":
        print(graph.to_json())
    elif output_format == "csv":
        print(_topology_to_csv(graph))
    else:
        print(graph.summary())
        if getattr(args, "verbose", False):
            for relationship in graph.relationships():
                source = graph.get_asset(relationship.source_asset_id)
                target = graph.get_asset(relationship.target_asset_id)
                src = source.address if source else relationship.source_asset_id
                dst = target.address if target else relationship.target_asset_id
                print(
                    f"{src} --[{relationship.type}]--> {dst} "
                    f"(conf={relationship.confidence:g})"
                )

    _print_topology_summary(graph)
    return 1 if worker_failed else 0


def _topology_to_csv(graph: TopologyGraph) -> str:
    lines = [
        "asset_id,address,hostname,os_family,os_name,os_confidence,first_seen,last_seen,tags"
    ]
    for asset in graph.assets():
        lines.append(
            ",".join(
                [
                    asset.asset_id,
                    asset.address,
                    asset.hostname or "",
                    asset.os_family or "",
                    asset.os_name or "",
                    str(asset.os_confidence) if asset.os_confidence is not None else "",
                    asset.first_seen,
                    asset.last_seen,
                    ";".join(asset.tags),
                ]
            )
        )
    lines.append("")
    lines.append(
        "relationship_id,source_asset_id,target_asset_id,type,evidence,"
        "method,confidence,first_seen,last_seen"
    )
    for relationship in graph.relationships():
        lines.append(
            ",".join(
                [
                    relationship.relationship_id,
                    relationship.source_asset_id,
                    relationship.target_asset_id,
                    relationship.type,
                    relationship.evidence.replace(",", ";"),
                    relationship.method,
                    str(relationship.confidence),
                    relationship.first_seen,
                    relationship.last_seen,
                ]
            )
        )
    return "\n".join(lines)


def _print_security_summary(findings: list[Finding]) -> None:
    counts: dict[str, int] = {}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    parts = [f"{severity}: {count}" for severity, count in sorted(counts.items())]
    print(
        f"Security findings: {len(findings)} total (" + ", ".join(parts) + ")",
        file=sys.stderr,
    )


def _run_security(args: argparse.Namespace) -> int:
    """Run passive security assessment checks on scan results."""
    try:
        addresses = resolve_ipv4(args.target)
    except (socket.gaierror, OSError) as exc:
        print(f"error: could not resolve {args.target}: {exc}", file=sys.stderr)
        return 2

    if not addresses:
        print(f"error: no IPv4 addresses for {args.target}", file=sys.stderr)
        return 2

    # Portas a usar: explicitas ou do perfil default.
    ports = args.ports
    if ports is None:
        try:
            with KnowledgeDatabase() as database:
                repository = PortRepository(database)
                profiles = repository.get_profiles()
                if "default" not in profiles:
                    print(
                        "error: default profile not available in local knowledge",
                        file=sys.stderr,
                    )
                    return 2
                ports = tuple(repository.get_ports("default", "tcp"))
        except (OSError, sqlite3.Error, ValueError) as exc:
            print(f"error: could not read local port knowledge: {exc}", file=sys.stderr)
            return 2

    if not ports:
        print("error: no ports to assess for security", file=sys.stderr)
        return 2

    worker_failed = False
    scan_results: list[tuple[str, int, ScanResult]] = []
    service_results: list[tuple[str, int, ServiceIdentification]] = []
    http_results: list[tuple[str, int, HttpObservation]] = []

    # --- Varredura de portas ------------------------------------------
    try:
        for address in addresses:
            for port in ports:
                try:
                    result = scan_port(address, port, args.timeout)
                    scan_results.append((address, port, result))
                except OSError as exc:
                    if exc.errno in {errno.EMFILE, errno.ENFILE}:
                        print(_FILE_DESCRIPTOR_ERROR, file=sys.stderr)
                        _print_security_summary([])
                        return 1
                    worker_failed = True
    except OSError as exc:
        if exc.errno not in {errno.EMFILE, errno.ENFILE}:
            raise
        print(_FILE_DESCRIPTOR_ERROR, file=sys.stderr)
        return 1

    # --- Identificação de serviços ------------------------------------
    open_ports = [
        (address, port) for address, port, result in scan_results
        if result.state == "open"
    ]
    if open_ports:
        try:
            for job, outcome in _run_ordered_jobs(
                lambda item: identify_service(item[0], item[1], args.timeout),
                open_ports,
                args.concurrency,
            ):
                address, port = job
                if isinstance(outcome, Exception):
                    if isinstance(outcome, OSError) and outcome.errno in {
                        errno.EMFILE,
                        errno.ENFILE,
                    }:
                        print(_FILE_DESCRIPTOR_ERROR, file=sys.stderr)
                        _print_security_summary([])
                        return 1
                    worker_failed = True
                    continue
                service_results.append((address, port, outcome))
        except OSError as exc:
            if exc.errno not in {errno.EMFILE, errno.ENFILE}:
                raise
            print(_FILE_DESCRIPTOR_ERROR, file=sys.stderr)
            return 1

    # --- Observação HTTP (opcional) -----------------------------------
    if args.include_http:
        http_ports = [80, 443]
        http_jobs = [(address, port) for address in addresses for port in http_ports]
        try:
            for job, outcome in _run_ordered_jobs(
                lambda item: observe_http(
                    item[0],
                    item[1],
                    tls=(item[1] == 443),
                    path="/",
                    timeout=args.timeout,
                ),
                http_jobs,
                args.concurrency,
            ):
                address, port = job
                if isinstance(outcome, Exception):
                    if isinstance(outcome, OSError) and outcome.errno in {
                        errno.EMFILE,
                        errno.ENFILE,
                    }:
                        print(_FILE_DESCRIPTOR_ERROR, file=sys.stderr)
                        _print_security_summary([])
                        return 1
                    worker_failed = True
                    continue
                http_results.append((address, port, outcome))
        except OSError as exc:
            if exc.errno not in {errno.EMFILE, errno.ENFILE}:
                raise
            print(_FILE_DESCRIPTOR_ERROR, file=sys.stderr)
            return 1

    # --- Fingerprint de SO (opcional) ---------------------------------
    # (coletado mas não usado diretamente nas verificações atuais;
    #  disponível para futuras verificações de segurança baseadas em SO)
    if args.include_os_fingerprint:
        os_port = ports[0] if ports else 80
        for address in addresses:
            try:
                assess_os(address, os_port, args.timeout)
            except OSError as exc:
                if exc.errno in {errno.EMFILE, errno.ENFILE}:
                    print(_FILE_DESCRIPTOR_ERROR, file=sys.stderr)
                    _print_security_summary([])
                    return 1
                worker_failed = True

    # --- Avaliação de segurança ---------------------------------------
    # Usa o primeiro endereço como target para os achados (ou cada um individualmente).
    findings: list[Finding] = []
    for address in addresses:
        addr_scan = [(a, p, r) for a, p, r in scan_results if a == address]
        addr_service = [(a, p, s) for a, p, s in service_results if a == address]
        addr_http = [(a, p, h) for a, p, h in http_results if a == address]
        findings.extend(
            assess_security(address, addr_scan, addr_service, addr_http)
        )

    # --- Saída --------------------------------------------------------
    output_format = getattr(args, "format", "text")
    if output_format == "json":
        print(_findings_to_json(findings))
    elif output_format == "csv":
        print(_findings_to_csv(findings))
    else:
        for finding in findings:
            severity_tag = finding.severity.upper()
            port_str = f":{finding.port}" if finding.port is not None else ""
            print(
                f"[{severity_tag}] {finding.check_id} ({finding.target}{port_str}): "
                f"{finding.title}"
            )
            if getattr(args, "verbose", False) or finding.severity in {
                "high",
                "critical",
                "medium",
            }:
                print(f"    {finding.description}")
                print(f"    Evidence: {finding.evidence}")
                print(f"    Recommendation: {finding.recommendation}")
                if finding.limitations:
                    print(f"    Limitations: {'; '.join(finding.limitations)}")
                print()

    _print_security_summary(findings)
    return 1 if worker_failed else 0


def _findings_to_json(findings: list[Finding]) -> str:
    import json

    data = [
        {
            "finding_id": f.finding_id,
            "target": f.target,
            "port": f.port,
            "protocol": f.protocol,
            "check_id": f.check_id,
            "title": f.title,
            "description": f.description,
            "severity": f.severity,
            "confidence": f.confidence,
            "evidence": f.evidence,
            "recommendation": f.recommendation,
            "timestamp": f.timestamp,
            "limitations": list(f.limitations),
        }
        for f in findings
    ]
    return json.dumps(data, ensure_ascii=False, indent=2)


def _findings_to_csv(findings: list[Finding]) -> str:
    lines = [
        "finding_id,target,port,protocol,check_id,title,description,"
        "severity,confidence,evidence,recommendation,timestamp,limitations"
    ]
    for f in findings:
        lines.append(
            ",".join(
                [
                    f.finding_id,
                    f.target,
                    str(f.port) if f.port is not None else "",
                    f.protocol or "",
                    f.check_id,
                    f.title.replace(",", ";"),
                    f.description.replace(",", ";"),
                    f.severity,
                    f.confidence,
                    f.evidence.replace(",", ";"),
                    f.recommendation.replace(",", ";"),
                    f.timestamp,
                    ";".join(f.limitations),
                ]
            )
        )
    return "\n".join(lines)


def _parse_plugin_params(param_list: list[str]) -> dict[str, object]:
    """Parse --param KEY=VALUE into a dict with type inference."""
    params: dict[str, object] = {}
    for item in param_list:
        if "=" not in item:
            raise PluginExecutionError(
                f"invalid parameter format '{item}'; expected KEY=VALUE"
            )
        key, value = item.split("=", 1)
        key = key.strip()
        value = value.strip()
        # Type inference: boolean, integer, or string.
        if value.lower() in {"true", "false"}:
            params[key] = value.lower() == "true"
        else:
            try:
                params[key] = int(value)
            except ValueError:
                params[key] = value
    return params


def _run_plugins(args: argparse.Namespace) -> int:
    """List, inspect or run plugins."""
    engine = PluginEngine(plugin_registry)
    subcommand = getattr(args, "plugin_command", None)

    if subcommand == "categories":
        cats = plugin_registry.list_categories()
        output_format = getattr(args, "format", "text")
        if output_format == "json":
            import json

            data = [
                {
                    "name": c.name,
                    "title": c.title,
                    "description": c.description,
                    "requires_authorization": c.requires_authorization,
                    "requires_confirmation": c.requires_confirmation,
                    "max_concurrent": c.max_concurrent,
                    "default_timeout": c.default_timeout,
                    "max_timeout": c.max_timeout,
                }
                for c in cats
            ]
            print(json.dumps(data, ensure_ascii=False, indent=2))
        else:
            for c in cats:
                auth = "auth-required" if c.requires_authorization else "open"
                confirm = " (confirmation required)" if c.requires_confirmation else ""
                print(
                    f"{c.name}: {c.title} [{auth}{confirm}] "
                    f"(max concurrency={c.max_concurrent}, "
                    f"timeout={c.default_timeout}s-{c.max_timeout}s)"
                )
        return 0

    if subcommand == "list":
        category = getattr(args, "category", None)
        if category:
            plugins = plugin_registry.list_by_category(category)
        else:
            plugins = plugin_registry.list_plugins()
        output_format = getattr(args, "format", "text")
        if output_format == "json":
            import json

            data = [
                {
                    "identifier": p.identifier,
                    "name": p.name,
                    "version": p.version,
                    "author": p.author,
                    "category": p.category,
                    "execution_type": p.execution_type,
                    "description": p.description,
                }
                for p in plugins
            ]
            print(json.dumps(data, ensure_ascii=False, indent=2))
        else:
            for p in plugins:
                cat_def = plugin_registry.category_def(p.category)
                auth = (
                    "auth-required"
                    if cat_def and cat_def.requires_authorization
                    else "open"
                )
                print(
                    f"{p.identifier} ({p.name} v{p.version}) [{p.category}] "
                    f"[{auth}] - {p.description}"
                )
        return 0

    if subcommand == "run":
        identifier = args.identifier
        try:
            params = _parse_plugin_params(getattr(args, "param", []))
        except PluginExecutionError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

        authorized = getattr(args, "authorized", False)
        permissions = tuple(getattr(args, "permission", []))
        timeout = getattr(args, "timeout", None)
        output_format = getattr(args, "format", "text")
        verbose = getattr(args, "verbose", False)

        try:
            result = engine.execute(
                identifier,
                params=params,
                authorized=authorized,
                granted_permissions=permissions,
                timeout=timeout,
            )
        except PluginPermissionError as exc:
            print(f"error: permission denied: {exc}", file=sys.stderr)
            return 2
        except PluginExecutionError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        except OSError as exc:
            if exc.errno in {errno.EMFILE, errno.ENFILE}:
                print(_FILE_DESCRIPTOR_ERROR, file=sys.stderr)
                return 1
            print(f"error: {exc}", file=sys.stderr)
            return 2

        if output_format == "json":
            import json

            print(
                json.dumps(
                    {
                        "plugin": identifier,
                        "result": result,
                    },
                    ensure_ascii=False,
                    indent=2,
                    default=str,
                )
            )
        else:
            print(f"Plugin {identifier} result:")
            if verbose:
                print(result)
            else:
                print(str(result)[:500])
        return 0

    # No subcommand specified: show help.
    print("error: plugin subcommand required (list, categories, run)", file=sys.stderr)
    return 2


def _run_traffic(args: argparse.Namespace) -> int:
    """Read and analyze PCAP capture files."""
    subcommand = getattr(args, "traffic_command", None)
    output_format = getattr(args, "format", "text")

    if subcommand == "stats":
        try:
            pcap = read_pcap(args.file)
        except (OSError, PcapReadError) as exc:
            print(f"error: could not read PCAP file: {exc}", file=sys.stderr)
            return 2

        summary = summarize_packets(pcap.packets)
        if output_format == "json":
            import json

            print(json.dumps(summary, ensure_ascii=False, indent=2))
        elif output_format == "csv":
            print(
                "total_packets,tcp,udp,other,total_bytes,unique_hosts,unique_ports"
            )
            print(
                f"{summary['total_packets']},{summary['tcp']},"
                f"{summary['udp']},{summary['other']},"
                f"{summary['total_bytes']},{summary['unique_hosts']},"
                f"{summary['unique_ports']}"
            )
        else:
            print(f"Arquivo PCAP: {args.file}")
            print(f"  Pacotes: {summary['total_packets']}")
            print(f"  TCP: {summary['tcp']}")
            print(f"  UDP: {summary['udp']}")
            print(f"  Outros: {summary['other']}")
            print(f"  Bytes totais: {summary['total_bytes']}")
            print(f"  Hosts únicos: {summary['unique_hosts']}")
            print(f"  Portas únicas: {summary['unique_ports']}")
        return 0

    if subcommand == "read":
        try:
            pcap = read_pcap(args.file)
        except (OSError, PcapReadError) as exc:
            print(f"error: could not read PCAP file: {exc}", file=sys.stderr)
            return 2

        packets = list(pcap.packets)

        # Aplica filtros
        if getattr(args, "host", None):
            packets = filter_by_host(packets, args.host)
        if getattr(args, "port", None):
            packets = filter_by_port(packets, args.port)
        if getattr(args, "protocol", None):
            packets = filter_by_protocol(packets, args.protocol)

        # Limite
        limit = getattr(args, "limit", 0)
        if limit > 0:
            packets = packets[:limit]

        verbose = getattr(args, "verbose", False)

        if output_format == "json":
            import json

            data = []
            for pkt in packets:
                decoded = decode_packet(pkt.data, pcap.linktype)
                data.append(
                    {
                        "index": pkt.index,
                        "timestamp": pkt.timestamp,
                        "captured_len": pkt.captured_len,
                        "original_len": pkt.original_len,
                        "decoded": decoded,
                    }
                )
            print(json.dumps(data, ensure_ascii=False, indent=2))
        elif output_format == "csv":
            print(
                "index,timestamp,src,dst,protocol,src_port,dst_port,length"
            )
            for pkt in packets:
                decoded = decode_packet(pkt.data, pcap.linktype)
                src = decoded.get("ipv4", {}).get("src", "")
                dst = decoded.get("ipv4", {}).get("dst", "")
                proto = decoded.get("ipv4", {}).get("protocol", "")
                src_port = ""
                dst_port = ""
                if "tcp" in decoded:
                    src_port = decoded["tcp"].get("src_port", "")
                    dst_port = decoded["tcp"].get("dst_port", "")
                elif "udp" in decoded:
                    src_port = decoded["udp"].get("src_port", "")
                    dst_port = decoded["udp"].get("dst_port", "")
                print(
                    f"{pkt.index},{pkt.timestamp},{src},{dst},{proto},"
                    f"{src_port},{dst_port},{pkt.original_len}"
                )
        else:
            print(f"Arquivo PCAP: {args.file}")
            print(f"  Linktype: {pcap.linktype}")
            print(f"  Pacotes exibidos: {len(packets)} de {pcap.packet_count}")
            print()
            for pkt in packets:
                decoded = decode_packet(pkt.data, pcap.linktype)
                src = decoded.get("ipv4", {}).get("src", "?")
                dst = decoded.get("ipv4", {}).get("dst", "?")
                proto = decoded.get("ipv4", {}).get("protocol", "?")
                info = ""
                if "tcp" in decoded:
                    tcp = decoded["tcp"]
                    info = f"TCP {tcp.get('src_port','?')} -> {tcp.get('dst_port','?')}"
                    flags = []
                    for f in ("syn", "ack", "fin", "rst", "psh", "urg"):
                        if tcp.get("flags", {}).get(f):
                            flags.append(f.upper())
                    if flags:
                        info += f" [{','.join(flags)}]"
                    info += f" payload={tcp.get('payload_len',0)}B"
                elif "udp" in decoded:
                    udp = decoded["udp"]
                    info = f"UDP {udp.get('src_port','?')} -> {udp.get('dst_port','?')}"
                    info += f" payload={udp.get('payload_len',0)}B"
                elif "dns" in decoded:
                    dns = decoded["dns"]
                    info = f"DNS id={dns.get('transaction_id',0)} queries={len(dns.get('queries',[]))}"
                elif "http" in decoded:
                    http = decoded["http"]
                    info = f"HTTP {http.get('method','?')} {http.get('path','?')} {http.get('status_code','')}"

                print(
                    f"#{pkt.index} t={pkt.timestamp:.6f} "
                    f"{src} -> {dst} proto={proto} len={pkt.original_len} "
                    f"{info}"
                )
                if verbose and "http" in decoded:
                    for name, value in decoded["http"].get("headers", []):
                        print(f"    {name}: {value}")
        return 0

    if subcommand == "live":
        if not is_capture_available():
            print(
                "error: captura em tempo real requer privilégios de root "
                "(raw sockets). Use 'traffic read' com um arquivo PCAP.",
                file=sys.stderr,
            )
            return 2

        try:
            packets = start_live_capture(
                interface=getattr(args, "interface", None),
                timeout=getattr(args, "timeout", 10.0),
                max_packets=getattr(args, "max_packets", 1000),
            )
        except PrivilegeError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        except OSError as exc:
            if exc.errno in {errno.EMFILE, errno.ENFILE}:
                print(_FILE_DESCRIPTOR_ERROR, file=sys.stderr)
                return 1
            print(f"error: captura falhou: {exc}", file=sys.stderr)
            return 2

        summary = summarize_packets(
            [
                type("P", (), {
                    "timestamp": p.timestamp,
                    "original_len": len(p.data),
                    "data": p.data,
                })()
                for p in packets
            ]
        )
        print(f"Captura ao vivo: {len(packets)} pacotes capturados")
        print(f"  TCP: {summary['tcp']}, UDP: {summary['udp']}, Outros: {summary['other']}")
        print(f"  Bytes: {summary['total_bytes']}")
        return 0

    # No subcommand specified: show help.
    print(
        "error: traffic subcommand required (read, stats, live)", file=sys.stderr
    )
    return 2


def _run_vuln(args: argparse.Namespace) -> int:
    """Run passive vulnerability assessment checks."""
    try:
        addresses = resolve_ipv4(args.target)
    except (socket.gaierror, OSError) as exc:
        print(f"error: could not resolve {args.target}: {exc}", file=sys.stderr)
        return 2

    if not addresses:
        print(f"error: no IPv4 addresses for {args.target}", file=sys.stderr)
        return 2

    # Portas a usar: explicitas ou do perfil default.
    ports = args.ports
    if ports is None:
        try:
            with KnowledgeDatabase() as database:
                repository = PortRepository(database)
                profiles = repository.get_profiles()
                if "default" not in profiles:
                    print(
                        "error: default profile not available in local knowledge",
                        file=sys.stderr,
                    )
                    return 2
                ports = tuple(repository.get_ports("default", "tcp"))
        except (OSError, sqlite3.Error, ValueError) as exc:
            print(f"error: could not read local port knowledge: {exc}", file=sys.stderr)
            return 2

    if not ports:
        print("error: no ports to assess for vulnerabilities", file=sys.stderr)
        return 2

    worker_failed = False
    scan_results: list[tuple[str, int, ScanResult]] = []
    service_results: list[tuple[str, int, ServiceIdentification]] = []
    http_results: list[tuple[str, int, HttpObservation]] = []
    os_results: list[tuple[str, OSFingerprint]] = []

    # --- Varredura de portas ------------------------------------------
    try:
        for address in addresses:
            for port in ports:
                try:
                    result = scan_port(address, port, args.timeout)
                    scan_results.append((address, port, result))
                except OSError as exc:
                    if exc.errno in {errno.EMFILE, errno.ENFILE}:
                        print(_FILE_DESCRIPTOR_ERROR, file=sys.stderr)
                        return 1
                    worker_failed = True
    except OSError as exc:
        if exc.errno not in {errno.EMFILE, errno.ENFILE}:
            raise
        print(_FILE_DESCRIPTOR_ERROR, file=sys.stderr)
        return 1

    # --- Identificação de serviços ------------------------------------
    open_ports = [
        (address, port) for address, port, result in scan_results
        if result.state == "open"
    ]
    if open_ports:
        try:
            for job, outcome in _run_ordered_jobs(
                lambda item: identify_service(item[0], item[1], args.timeout),
                open_ports,
                args.concurrency,
            ):
                address, port = job
                if isinstance(outcome, Exception):
                    if isinstance(outcome, OSError) and outcome.errno in {
                        errno.EMFILE,
                        errno.ENFILE,
                    }:
                        print(_FILE_DESCRIPTOR_ERROR, file=sys.stderr)
                        return 1
                    worker_failed = True
                    continue
                service_results.append((address, port, outcome))
        except OSError as exc:
            if exc.errno not in {errno.EMFILE, errno.ENFILE}:
                raise
            print(_FILE_DESCRIPTOR_ERROR, file=sys.stderr)
            return 1

    # --- Observação HTTP (opcional) -----------------------------------
    if args.include_http:
        http_ports = [80, 443]
        http_jobs = [(address, port) for address in addresses for port in http_ports]
        try:
            for job, outcome in _run_ordered_jobs(
                lambda item: observe_http(
                    item[0],
                    item[1],
                    tls=(item[1] == 443),
                    path="/",
                    timeout=args.timeout,
                ),
                http_jobs,
                args.concurrency,
            ):
                address, port = job
                if isinstance(outcome, Exception):
                    if isinstance(outcome, OSError) and outcome.errno in {
                        errno.EMFILE,
                        errno.ENFILE,
                    }:
                        print(_FILE_DESCRIPTOR_ERROR, file=sys.stderr)
                        return 1
                    worker_failed = True
                    continue
                http_results.append((address, port, outcome))
        except OSError as exc:
            if exc.errno not in {errno.EMFILE, errno.ENFILE}:
                raise
            print(_FILE_DESCRIPTOR_ERROR, file=sys.stderr)
            return 1

    # --- Fingerprint de SO (opcional) ---------------------------------
    if args.include_os_fingerprint:
        os_port = ports[0] if ports else 80
        for address in addresses:
            try:
                assessment = assess_os(address, os_port, args.timeout)
                os_results.append((address, assessment))
            except OSError as exc:
                if exc.errno in {errno.EMFILE, errno.ENFILE}:
                    print(_FILE_DESCRIPTOR_ERROR, file=sys.stderr)
                    return 1
                worker_failed = True

    # --- Avaliação de vulnerabilidades --------------------------------
    vulns: list[Vulnerability] = []
    for address in addresses:
        addr_scan = [(a, p, r) for a, p, r in scan_results if a == address]
        addr_service = [(a, p, s) for a, p, s in service_results if a == address]
        addr_http = [(a, p, h) for a, p, h in http_results if a == address]
        addr_os = [(a, o) for a, o in os_results if a == address]
        vulns.extend(
            assess_vulnerabilities(address, addr_scan, addr_service, addr_http, addr_os)
        )

    # --- Saída --------------------------------------------------------
    output_format = getattr(args, "format", "text")
    verbose = getattr(args, "verbose", False)

    if output_format == "json":
        import json

        data = [
            {
                "vuln_id": v.vuln_id,
                "cve_id": v.cve_id,
                "target": v.target,
                "port": v.port,
                "protocol": v.protocol,
                "title": v.title,
                "description": v.description,
                "severity": v.severity,
                "confidence": v.confidence,
                "evidence": v.evidence,
                "recommendation": v.recommendation,
                "references": list(v.references),
                "timestamp": v.timestamp,
            }
            for v in vulns
        ]
        print(json.dumps(data, ensure_ascii=False, indent=2))
    elif output_format == "csv":
        print(
            "vuln_id,cve_id,target,port,protocol,title,description,"
            "severity,confidence,evidence,recommendation,references,timestamp"
        )
        for v in vulns:
            print(
                ",".join(
                    [
                        v.vuln_id,
                        v.cve_id or "",
                        v.target,
                        str(v.port) if v.port is not None else "",
                        v.protocol or "",
                        v.title.replace(",", ";"),
                        v.description.replace(",", ";"),
                        v.severity,
                        v.confidence,
                        v.evidence.replace(",", ";"),
                        v.recommendation.replace(",", ";"),
                        ";".join(v.references),
                        v.timestamp,
                    ]
                )
            )
    else:
        for vuln in vulns:
            severity_tag = vuln.severity.upper()
            port_str = f":{vuln.port}" if vuln.port is not None else ""
            print(
                f"[{severity_tag}] {vuln.vuln_id} ({vuln.target}{port_str}): "
                f"{vuln.title}"
            )
            if verbose or vuln.severity in {"high", "critical", "medium"}:
                print(f"    {vuln.description}")
                print(f"    Evidence: {vuln.evidence}")
                print(f"    Recommendation: {vuln.recommendation}")
                if vuln.references:
                    print(f"    References: {'; '.join(vuln.references)}")
                print()

    print(
        f"Vulnerabilities: {len(vulns)} total",
        file=sys.stderr,
    )
    return 1 if worker_failed else 0


def _run_report(args: argparse.Namespace) -> int:
    """Generate technical reports and asset inventory."""
    subcommand = getattr(args, "report_command", None)
    output_format = getattr(args, "format", "text")

    if subcommand == "inventory":
        inventory = AssetInventory()
        target = getattr(args, "target", None)
        ports = args.ports
        if ports is None:
            try:
                with KnowledgeDatabase() as database:
                    repository = PortRepository(database)
                    profiles = repository.get_profiles()
                    if "default" not in profiles:
                        print(
                            "error: default profile not available in local knowledge",
                            file=sys.stderr,
                        )
                        return 2
                    ports = tuple(repository.get_ports("default", "tcp"))
            except (OSError, sqlite3.Error, ValueError) as exc:
                print(f"error: could not read local port knowledge: {exc}", file=sys.stderr)
                return 2

        if not ports:
            print("error: no ports for inventory", file=sys.stderr)
            return 2

        try:
            addresses = resolve_ipv4(target) if target else ("127.0.0.1",)
        except (socket.gaierror, OSError) as exc:
            print(f"error: could not resolve {target}: {exc}", file=sys.stderr)
            return 2

        for address in addresses:
            for port in ports:
                try:
                    result = scan_port(address, port, args.timeout)
                    if result.state == "open":
                        inventory.add_or_update_asset(
                            asset_id=f"host:{address}",
                            address=address,
                            services=(f"{result.protocol}/{result.port}",),
                            open_ports=(port,),
                        )
                except OSError as exc:
                    if exc.errno in {errno.EMFILE, errno.ENFILE}:
                        print(_FILE_DESCRIPTOR_ERROR, file=sys.stderr)
                        return 1

        if output_format == "json":
            print(inventory.to_json())
        elif output_format == "csv":
            print(generate_inventory_report(inventory, "csv"))
        else:
            print(inventory.summary())
        return 0

    if subcommand == "generate":
        report_id = getattr(args, "report_id", "report-1")
        title = getattr(args, "title", "Network Scanner Technical Report")
        target = getattr(args, "target", None)
        ports = args.ports
        if ports is None:
            try:
                with KnowledgeDatabase() as database:
                    repository = PortRepository(database)
                    profiles = repository.get_profiles()
                    if "default" not in profiles:
                        print(
                            "error: default profile not available in local knowledge",
                            file=sys.stderr,
                        )
                        return 2
                    ports = tuple(repository.get_ports("default", "tcp"))
            except (OSError, sqlite3.Error, ValueError) as exc:
                print(f"error: could not read local port knowledge: {exc}", file=sys.stderr)
                return 2

        if not ports:
            print("error: no ports for report", file=sys.stderr)
            return 2

        try:
            addresses = resolve_ipv4(target) if target else ("127.0.0.1",)
        except (socket.gaierror, OSError) as exc:
            print(f"error: could not resolve {target}: {exc}", file=sys.stderr)
            return 2

        report = TechnicalReport(report_id=report_id, title=title)
        worker_failed = False

        # Scan
        scan_results = []
        for address in addresses:
            for port in ports:
                try:
                    result = scan_port(address, port, args.timeout)
                    scan_results.append((address, port, result))
                    if result.state == "open":
                        report.add_asset(
                            asset_id=f"host:{address}",
                            address=address,
                            open_ports=(port,),
                        )
                except OSError as exc:
                    if exc.errno in {errno.EMFILE, errno.ENFILE}:
                        print(_FILE_DESCRIPTOR_ERROR, file=sys.stderr)
                        return 1
                    worker_failed = True

        report.add_execution(
            execution_id=f"{report_id}-scan",
            command="scan",
            target=target or ",".join(addresses),
            hosts_scanned=len(addresses),
            ports_probed=len(ports),
            findings_count=len(scan_results),
            vulnerabilities_count=0,
        )

        # Security (opcional)
        if getattr(args, "include_security", False):
            service_results = []
            open_ports = [
                (address, port) for address, port, result in scan_results
                if result.state == "open"
            ]
            if open_ports:
                try:
                    for job, outcome in _run_ordered_jobs(
                        lambda item: identify_service(item[0], item[1], args.timeout),
                        open_ports,
                        args.concurrency,
                    ):
                        addr, port = job
                        if isinstance(outcome, Exception):
                            if isinstance(outcome, OSError) and outcome.errno in {
                                errno.EMFILE, errno.ENFILE,
                            }:
                                print(_FILE_DESCRIPTOR_ERROR, file=sys.stderr)
                                return 1
                            worker_failed = True
                            continue
                        service_results.append((addr, port, outcome))
                except OSError as exc:
                    if exc.errno not in {errno.EMFILE, errno.ENFILE}:
                        raise
                    print(_FILE_DESCRIPTOR_ERROR, file=sys.stderr)
                    return 1

            # Vulnerability (opcional)
            if getattr(args, "include_vuln", False):
                vulns = assess_vulnerabilities(
                    target or addresses[0] if addresses else "127.0.0.1",
                    scan_results,
                    service_results,
                    [],
                    [],
                )
                for v in vulns:
                    report.add_vulnerability(v.severity)

        # HTTP (opcional)
        if getattr(args, "include_http", False):
            http_ports = [80, 443]
            http_jobs = [(address, port) for address in addresses for port in http_ports]
            try:
                for job, outcome in _run_ordered_jobs(
                    lambda item: observe_http(
                        item[0], item[1], tls=(item[1] == 443), path="/",
                        timeout=args.timeout,
                    ),
                    http_jobs,
                    args.concurrency,
                ):
                    addr, port = job
                    if isinstance(outcome, Exception):
                        if isinstance(outcome, OSError) and outcome.errno in {
                            errno.EMFILE, errno.ENFILE,
                        }:
                            print(_FILE_DESCRIPTOR_ERROR, file=sys.stderr)
                            return 1
                        worker_failed = True
                        continue
                # HTTP não adiciona ao relatório diretamente, apenas conta
                report.add_execution(
                    execution_id=f"{report_id}-http",
                    command="http",
                    target=target or ",".join(addresses),
                    hosts_scanned=len(addresses),
                    ports_probed=len(http_ports),
                    findings_count=len(http_jobs),
                    vulnerabilities_count=0,
                )
            except OSError as exc:
                if exc.errno not in {errno.EMFILE, errno.ENFILE}:
                    raise
                print(_FILE_DESCRIPTOR_ERROR, file=sys.stderr)
                return 1

        if output_format == "json":
            import json
            print(report.to_json())
        elif output_format == "csv":
            print(generate_report(report, "csv"))
        else:
            print(report.summary())

        return 1 if worker_failed else 0

    # No subcommand specified: show help.
    print(
        "error: report subcommand required (generate, inventory)", file=sys.stderr
    )
    return 2


def initialize_vulnerability_base() -> VulnerabilityRepository:
    """Open the knowledge base and seed the validated initial records once.

    Seeding is idempotent: records use INSERT OR REPLACE keyed by CVE ID, so
    running this repeatedly never duplicates entries (AGENTS.md §5).
    """
    database = KnowledgeDatabase()
    repository = VulnerabilityRepository(database)
    if repository.count() == 0:
        for vulnerability in build_seed_vulnerabilities():
            repository.save_vulnerability(vulnerability)
        logger.info(
            "vulnerability intelligence base seeded with %d record(s)",
            repository.count(),
        )
    return repository


def _cve_row_listing(rows: list[dict]) -> None:
    for row in rows:
        categories = ",".join(row["categories"]) if row["categories"] else "-"
        year = row["year"] or "?"
        print(
            f"{row['cve_id']} | {row['severity']} | {row['product']} | "
            f"{categories} | {year} | {row['verification_status']} | {row['name']}"
        )


def _run_cve_list(args: argparse.Namespace) -> int:
    """List stored CVEs with pagination."""
    with KnowledgeDatabase() as database:
        repository = VulnerabilityRepository(database)
        try:
            rows = repository.list_vulnerabilities(
                limit=args.limit, offset=args.offset, sort=args.sort
            )
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        output_format = getattr(args, "format", "text")
        if output_format == "json":
            print(json.dumps(rows, ensure_ascii=False, indent=2))
        elif output_format == "csv":
            print("cve_id,severity,product,categories,year,verification_status,name")
            for row in rows:
                print(
                    ",".join(
                        [
                            row["cve_id"], row["severity"],
                            row["product"].replace(",", ";"),
                            ";".join(row["categories"]),
                            row["year"] or "",
                            row["verification_status"],
                            row["name"].replace(",", ";"),
                        ]
                    )
                )
        else:
            if not rows:
                print("no vulnerabilities stored in the base")
                return 0
            _cve_row_listing(rows)
            print(
                f"\n{len(rows)} record(s) shown (offset {args.offset}); "
                f"total {repository.count()}",
                file=sys.stderr,
            )
    return 0


def _run_cve_show(args: argparse.Namespace) -> int:
    """Show one CVE with all its child records."""
    with KnowledgeDatabase() as database:
        repository = VulnerabilityRepository(database)
        try:
            record = repository.get_vulnerability(args.cve_id)
        except VulnerabilityNotFoundError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

        output_format = getattr(args, "format", "text")
        if output_format == "json":
            print(json.dumps(record, ensure_ascii=False, indent=2))
            return 0
        if output_format == "csv":
            print("field,value")
            for key in ("cve_id", "name", "severity"):
                print(f"{key},{record[key]}")
            return 0

        verbose = getattr(args, "verbose", False)
        print(f"{record['cve_id']}: {record['name']}")
        print(f"  severity: {record['severity']} ({record['verification_status'] if 'verification_status' in record else record['source']['kind']})")
        print(f"  cvss: {record['cvss'] if record['cvss'] is not None else 'not available'}")
        if record["cvss_vector"]:
            print(f"  cvss vector: {record['cvss_vector']}")
        if record["cwe"]:
            print(f"  cwe: {record['cwe']}")
        print(f"  product: {record['vendor']} / {record['product']} / {record['component']}")
        print(f"  published: {record['published_date'] or 'not available'}")
        print(f"  updated: {record['updated_date'] or 'not available'}")
        print(f"  remote detection: {record['remote_detection']}")
        print(f"  exploitation: {record['exploitation_status']} (known exploited: {'yes' if record['known_exploited'] else 'no'})")
        print(f"  description: {record['description']}")
        print(f"  impact: {record['impact']}")
        print("  affected versions:")
        for item in record["affected_versions"]:
            context = f" — {item['context']}" if item["context"] else ""
            print(f"    - {item['vendor']} {item['product']}: {item['version_spec']}{context}")
        print("  fixed versions:")
        for item in record["fixed_versions"]:
            note = f" — {item['backport_note']}" if item["backport_note"] else ""
            print(f"    - {item['version_spec']}{note}")
        print("  exploitation conditions:")
        for item in record["conditions"]:
            flags = []
            if item["requires_authenticated_access"]:
                flags.append("authenticated")
            if item["requires_specific_config"]:
                flags.append("config")
            suffix = f" [{', '.join(flags)}]" if flags else ""
            print(f"    - {item['description']}{suffix}")
        print("  detection methods:")
        for item in record["detection_methods"]:
            print(
                f"    - {item['name']} ({item['remote_detection']}): "
                f"{item['description']}"
            )
            if verbose:
                for limitation in item.get("limitations", ()):
                    print(f"      limitation: {limitation}")
        if verbose:
            print("  limitations:")
            for limitation in record["limitations"]:
                print(f"    - {limitation}")
        print("  official references:")
        for reference in record["references"]:
            label = f" ({reference['label']})" if reference["label"] else ""
            print(f"    - [{reference['kind']}] {reference['url']}{label}")
        print(
            f"  last validated: {record['last_validated_at']} | "
            f"source: {record['source']['kind']} ({record['source']['description']})"
        )
    return 0


def _run_cve_search(args: argparse.Namespace) -> int:
    """Search with combinable filters, all values bound as SQL parameters."""
    with KnowledgeDatabase() as database:
        repository = VulnerabilityRepository(database)
        try:
            rows = repository.search_vulnerabilities(
                keyword=args.keyword,
                product=args.product,
                vendor=args.vendor,
                category=args.category,
                protocol=args.protocol,
                severity=args.severity,
                cwe=args.cwe,
                year=args.year,
                exploitation_status=args.exploitation_status,
                verification_status=args.verification_status,
                limit=args.limit,
                offset=args.offset,
            )
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        output_format = getattr(args, "format", "text")
        if output_format == "json":
            print(json.dumps(rows, ensure_ascii=False, indent=2))
        elif output_format == "csv":
            print("cve_id,severity,product,categories,year,verification_status,name")
            for row in rows:
                print(
                    ",".join(
                        [
                            row["cve_id"], row["severity"],
                            row["product"].replace(",", ";"),
                            ";".join(row["categories"]),
                            row["year"] or "",
                            row["verification_status"],
                            row["name"].replace(",", ";"),
                        ]
                    )
                )
        else:
            if not rows:
                print("no vulnerabilities matched the filters")
                return 0
            _cve_row_listing(rows)
            print(
                f"\n{len(rows)} record(s) matched",
                file=sys.stderr,
            )
    return 0


def _run_cve_stats(args: argparse.Namespace) -> int:
    """Show aggregate statistics; never invents numbers for an empty base."""
    with KnowledgeDatabase() as database:
        repository = VulnerabilityRepository(database)
        stats = repository.stats()
        output_format = getattr(args, "format", "text")
        if output_format == "json":
            print(json.dumps(stats, ensure_ascii=False, indent=2))
            return 0
        if output_format == "csv":
            print("section,key,count")
            for section, values in stats.items():
                if isinstance(values, dict):
                    for key, count in values.items():
                        print(f"{section},{key},{count}")
                else:
                    print(f"{section},,{values}")
            return 0

        if stats["total"] == 0:
            print("the vulnerability intelligence base is empty")
            return 0
        print(f"total CVEs: {stats['total']}")
        for label, key in (
            ("by severity", "by_severity"),
            ("by category", "by_category"),
            ("by protocol", "by_protocol"),
            ("by vendor", "by_vendor"),
            ("by year", "by_year"),
        ):
            values = stats[key]
            if not values:
                continue
            rendered = ", ".join(f"{k}: {v}" for k, v in values.items())
            print(f"{label}: {rendered}")
        print(f"known exploited: {stats['known_exploited']}")
        print(f"records with outdated validation: {stats['outdated_records']}")
        print(f"records without sufficient data: {stats['insufficient_data']}")
    return 0


def _run_cve(args: argparse.Namespace) -> int:
    """Route the cve subcommand to its handler."""
    subcommand = getattr(args, "cve_command", None)
    if subcommand == "list":
        return _run_cve_list(args)
    if subcommand == "show":
        return _run_cve_show(args)
    if subcommand == "search":
        return _run_cve_search(args)
    if subcommand == "stats":
        return _run_cve_stats(args)
    print(
        "error: cve subcommand required (list, show, search, stats)",
        file=sys.stderr,
    )
    return 2


def _run_profiles(args: argparse.Namespace) -> int:
    """List, inspect or edit local port profiles."""
    action = args.profile_action
    try:
        with KnowledgeDatabase() as database:
            repository = PortRepository(database)
            if action == "list":
                for name in repository.get_profiles():
                    tcp = len(repository.get_ports(name, "tcp"))
                    udp = len(repository.get_ports(name, "udp"))
                    print(f"{_safe_terminal_text(name)}: {tcp} tcp, {udp} udp")
                return 0

            if action == "show":
                if not repository.profile_exists(args.name):
                    return _print_unknown_profile(args.name)
                print(f"profile: {_safe_terminal_text(args.name)}")
                for protocol in ("tcp", "udp"):
                    ports = repository.get_ports(args.name, protocol)
                    rendered = ", ".join(str(port) for port in ports) or "(none)"
                    print(f"{protocol}: {rendered}")
                return 0

            if action == "create":
                if repository.create_profile(args.name):
                    print(f"profile {args.name!r} created")
                    return 0
                print(f"error: profile {args.name!r} already exists", file=sys.stderr)
                return 1

            if action == "delete":
                if args.name in builtin_profile_names():
                    print(
                        f"error: built-in profile {args.name!r} cannot be deleted",
                        file=sys.stderr,
                    )
                    return 2
                if repository.delete_profile(args.name):
                    print(f"profile {args.name!r} deleted")
                    return 0
                return _print_unknown_profile(args.name)

            if action in {"add", "remove"}:
                if not repository.profile_exists(args.name):
                    return _print_unknown_profile(args.name)
                if action == "add":
                    if repository.add_profile_port(
                        args.name, args.protocol, args.port
                    ):
                        print(
                            f"port {args.port}/{args.protocol} added to profile "
                            f"{args.name!r}"
                        )
                        return 0
                    print(
                        f"error: port {args.port}/{args.protocol} already present "
                        f"in profile {args.name!r}",
                        file=sys.stderr,
                    )
                    return 1

                if repository.remove_profile_port(
                    args.name, args.protocol, args.port
                ):
                    print(
                        f"port {args.port}/{args.protocol} removed from profile "
                        f"{args.name!r}"
                    )
                    return 0
                print(
                    f"error: port {args.port}/{args.protocol} is not present in "
                    f"profile {args.name!r}",
                    file=sys.stderr,
                )
                return 1

            print(
                f"error: unsupported profiles action {action!r}", file=sys.stderr
            )
            return 2
    except BuiltinProfileError as exc:
        print(
            f"error: built-in profile {str(exc)!r} cannot be deleted",
            file=sys.stderr,
        )
        return 2
    except ProfileNotFoundError as exc:
        return _print_unknown_profile(str(exc))
    except (OSError, sqlite3.Error, ValueError) as exc:
        print(
            f"error: could not access local profile knowledge: {exc}",
            file=sys.stderr,
        )
        return 2


def _run_knowledge(args: argparse.Namespace) -> int:
    """Inspect local service/port records without treating them as live evidence."""
    try:
        with KnowledgeDatabase() as database:
            entries = PortRepository(database).get_port_knowledge(
                args.port, args.protocol
            )
    except (OSError, sqlite3.Error, ValueError) as exc:
        print(
            f"error: could not read local port knowledge: {exc}", file=sys.stderr
        )
        return 2

    if not entries:
        print(f"no local records for {args.port}/{args.protocol}")
        return 0
    print(f"{args.port}/{args.protocol}:")
    for entry in entries:
        service = _safe_terminal_text(entry.service)
        detail = (
            f" - {_safe_terminal_text(entry.description)}"
            if entry.description
            else ""
        )
        print(f"  {service}{detail}")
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
    # Structured output must keep stdout machine-readable, so the banner goes
    # to stderr whenever json/csv is requested (EVO-006).
    structured_output = getattr(args, "format", "text") != "text"
    show_banner(stream=sys.stderr if command or structured_output else None)
    if command == "discover":
        logger.info("starting host discovery for %s", args.target)
        return _run_discovery(args)
    if command == "services":
        logger.info("identifying services on %s", args.target)
        return _run_services(args)
    if command == "http":
        logger.info("observing HTTP/%s on %s", args.scheme, args.target)
        return _run_http(args)
    if command == "topology":
        logger.info("building topology for %s", args.target)
        return _run_topology(args)
    if command == "security":
        logger.info("running security assessment for %s", args.target)
        return _run_security(args)
    if command == "plugins":
        logger.info("running plugins command: %s", getattr(args, "plugin_command", None))
        return _run_plugins(args)
    if command == "traffic":
        logger.info("running traffic command: %s", getattr(args, "traffic_command", None))
        return _run_traffic(args)
    if command == "vuln":
        logger.info("running vulnerability assessment for %s", args.target)
        return _run_vuln(args)
    if command == "report":
        logger.info("generating report: %s", getattr(args, "report_command", None))
        return _run_report(args)
    if command == "cve":
        logger.info("querying vulnerability intelligence: %s", getattr(args, "cve_command", None))
        return _run_cve(args)
    if command == "profiles":
        logger.info("administering local profiles: %s", args.profile_action)
        return _run_profiles(args)
    if command == "knowledge":
        logger.info("looking up local port knowledge")
        return _run_knowledge(args)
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
    output_format = getattr(args, "format", "text")
    rows: list[dict[str, object]] | None = [] if output_format != "text" else None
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
                        f"  detail: {_safe_terminal_text(result.detail)}"
                    )
    except OSError as exc:
        if exc.errno not in {errno.EMFILE, errno.ENFILE}:
            raise
        print(_FILE_DESCRIPTOR_ERROR, file=sys.stderr)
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
                print(_FILE_DESCRIPTOR_ERROR, file=sys.stderr)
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
                f"{_safe_terminal_text(evidence)}"
            )
    return 1 if probe_failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
