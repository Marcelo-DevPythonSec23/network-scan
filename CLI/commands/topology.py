"""Handler do comando ``topology`` (EVO-015 Etapa I).

Movido do antigo ``main.py`` monolítico. Mantém o mesmo contrato de entrada
(``argparse.Namespace``) e saída (código de retorno 0/1/2), a mesma ordem de
apresentação e as mesmas mensagens.
"""

from __future__ import annotations

import argparse
import errno
import socket
import sqlite3
import sys

from CLI.engine import (
    FILE_DESCRIPTOR_ERROR,
    run_host_jobs,
    run_ordered_jobs,
)
from discovery.dns import resolve_ipv4
from discovery.hosts import HostResult
from discovery.result import ScanResult
from discovery.tcp import scan_port
from fingerprint.OS import OSFingerprint
from fingerprint.os_fingerprint import assess_os
from fingerprint.service import ServiceIdentification, identify_service
from knowledge.database import KnowledgeDatabase
from knowledge.repository import PortRepository
from topology.collector import (
    collect_from_discovery,
    collect_from_os_fingerprint,
    collect_from_scan,
    collect_from_services,
)
from topology.graph import TopologyGraph




def _print_topology_summary(graph: TopologyGraph) -> None:
    print(
        f"Topology: {graph.asset_count()} asset(s), "
        f"{graph.relationship_count()} relationship(s)",
        file=sys.stderr,
    )


def run_topology(args: argparse.Namespace) -> int:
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

    # --- Descoberta de hosts (execução única, resultados compartilhados) ---
    # Os resultados da descoberta são reutilizados pelas etapas seguintes:
    # executar run_host_jobs uma segunda vez duplicaria todos os probes TCP
    # sobre os mesmos alvos e portas (EVO-015 Etapa II).
    host_results: list[tuple[str, HostResult | Exception]] = []
    try:
        for host, outcome in run_host_jobs(
            addresses, tuple(ports), args.timeout, args.concurrency
        ):
            if isinstance(outcome, Exception):
                if isinstance(outcome, OSError) and outcome.errno in {
                    errno.EMFILE,
                    errno.ENFILE,
                }:
                    print(FILE_DESCRIPTOR_ERROR, file=sys.stderr)
                    _print_topology_summary(graph)
                    return 1
                worker_failed = True
                print(
                    f"error: topology discovery failed for {host}: "
                    f"{type(outcome).__name__}: {outcome}",
                    file=sys.stderr,
                )
                continue
            host_results.append((host, outcome))
            graph = collect_from_discovery(graph, [(host, outcome)])
    except OSError as exc:
        if exc.errno not in {errno.EMFILE, errno.ENFILE}:
            raise
        print(FILE_DESCRIPTOR_ERROR, file=sys.stderr)
        _print_topology_summary(graph)
        return 1

    # --- Varredura de portas nos hosts alcançáveis -------------------
    # Derivado dos resultados já coletados acima, sem novos probes de
    # descoberta. Cada par host/porta ainda precisa de um probe próprio:
    # a descoberta para na primeira porta que responde.
    reachable = [
        (host, outcome) for host, outcome in host_results
        if not isinstance(outcome, Exception) and outcome.state == "up"
    ]
    scan_results: list[tuple[str, int, ScanResult]] = []
    for host, _ in reachable:
        for port in ports:
            try:
                result = scan_port(host, port, args.timeout)
                scan_results.append((host, port, result))
            except OSError as exc:
                if exc.errno in {errno.EMFILE, errno.ENFILE}:
                    print(FILE_DESCRIPTOR_ERROR, file=sys.stderr)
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
            for service_job, service_outcome in run_ordered_jobs(
                lambda item: identify_service(item[0], item[1], args.timeout),
                service_jobs,
                args.concurrency,
            ):
                host, port = service_job
                if isinstance(service_outcome, Exception):
                    if isinstance(service_outcome, OSError) and service_outcome.errno in {
                        errno.EMFILE,
                        errno.ENFILE,
                    }:
                        print(FILE_DESCRIPTOR_ERROR, file=sys.stderr)
                        _print_topology_summary(graph)
                        return 1
                    worker_failed = True
                    continue
                service_identifications.append((host, port, service_outcome))
        except OSError as exc:
            if exc.errno not in {errno.EMFILE, errno.ENFILE}:
                raise
            print(FILE_DESCRIPTOR_ERROR, file=sys.stderr)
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
                    print(FILE_DESCRIPTOR_ERROR, file=sys.stderr)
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


if __name__ == '__main__':
    pass
