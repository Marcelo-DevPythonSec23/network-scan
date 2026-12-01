"""Coleta e correlação de resultados de scan para construir a topologia.

Este módulo pega os resultados já produzidos pelos comandos `scan`,
`discover`, `services` e `--os-fingerprint` e os converte em ativos e
relações de um :class:`TopologyGraph`. Não executa probes por conta própria;
apenas correlciona evidências observadas.
"""

from __future__ import annotations

from typing import Literal

from discovery.result import ScanResult
from discovery.hosts import HostResult
from fingerprint.service import ServiceIdentification
from fingerprint.OS import OSFingerprint
from topology.graph import TopologyGraph, build_topology_from_scan_results


def _asset_id_for_address(address: str) -> str:
    return f"host:{address}"


def collect_from_discovery(
    graph: TopologyGraph,
    hosts: list[tuple[str, HostResult]],
) -> TopologyGraph:
    """Adiciona hosts descobertos ao grafo."""
    scan_results: list[tuple[str, int, str, str | None, str | None]] = []
    host_results: list[tuple[str, str, int | None, str]] = []
    service_results: list[tuple] = []
    os_results: list[tuple] = []

    for address, result in hosts:
        host_results.append(
            (address, result.state, result.port, result.evidence)
        )
        # Uma porta de descoberta bem-sucedida vira também um resultado de scan.
        if result.port is not None:
            state = "open" if result.state == "up" else "closed"
            scan_results.append(
                (address, result.port, state, None, result.evidence)
            )

    return build_topology_from_scan_results(
        graph,
        execution_id="discovery",
        scan_results=scan_results,
        host_results=host_results,
        service_results=service_results,
        os_results=os_results,
    )


def collect_from_scan(
    graph: TopologyGraph,
    results: list[tuple[str, int, ScanResult]],
) -> TopologyGraph:
    """Adiciona resultados de varredura de portas ao grafo."""
    scan_results: list[tuple[str, int, str, str | None, str | None]] = []
    host_results: list[tuple[str, str, int | None, str]] = []
    service_results: list[tuple] = []
    os_results: list[tuple] = []

    for address, port, result in results:
        state = result.state
        reason = result.reason
        detail = result.detail
        scan_results.append((address, port, state, reason, detail))
        host_results.append((address, "up", port, detail or state))

    return build_topology_from_scan_results(
        graph,
        execution_id="scan",
        scan_results=scan_results,
        host_results=host_results,
        service_results=service_results,
        os_results=os_results,
    )


def collect_from_services(
    graph: TopologyGraph,
    identifications: list[tuple[str, int, ServiceIdentification]],
) -> TopologyGraph:
    """Adiciona identificações de serviços ao grafo."""
    scan_results: list[tuple[str, int, str, str | None, str | None]] = []
    host_results: list[tuple[str, str, int | None, str]] = []
    service_results: list[tuple] = []
    os_results: list[tuple] = []

    for address, port, identification in identifications:
        evidence_items = [
            (item.method, item.observation) for item in identification.evidence
        ]
        service_results.append(
            (
                address,
                port,
                identification.state,
                identification.service,
                identification.confidence,
                tuple(evidence_items),
                tuple(identification.limitations),
            )
        )
        host_results.append(
            (address, identification.state, port, identification.state)
        )

    return build_topology_from_scan_results(
        graph,
        execution_id="services",
        scan_results=scan_results,
        host_results=host_results,
        service_results=service_results,
        os_results=os_results,
    )


def collect_from_os_fingerprint(
    graph: TopologyGraph,
    assessments: list[tuple[str, OSFingerprint]],
) -> TopologyGraph:
    """Adiciona avaliações de SO ao grafo."""
    scan_results: list[tuple[str, int, str, str | None, str | None]] = []
    host_results: list[tuple[str, str, int | None, str]] = []
    service_results: list[tuple] = []
    os_results: list[tuple] = []

    for address, fingerprint in assessments:
        evidence_items = [
            (item.method, item.observation) for item in fingerprint.evidence
        ]
        os_results.append(
            (
                address,
                fingerprint.status,
                fingerprint.family,
                fingerprint.name,
                fingerprint.confidence,
                tuple(evidence_items),
            )
        )
        host_results.append((address, fingerprint.status, None, fingerprint.status))

    return build_topology_from_scan_results(
        graph,
        execution_id="os-fingerprint",
        scan_results=scan_results,
        host_results=host_results,
        service_results=service_results,
        os_results=os_results,
    )


def collect_all(
    graph: TopologyGraph | None = None,
    **collections: object,
) -> TopologyGraph:
    """Constrói um grafo a partir de coleções nomeadas de resultados.

    Argumentos nomeados aceitos:
      discovery, scan, services, os_fingerprint
    """
    if graph is None:
        graph = TopologyGraph()

    if "discovery" in collections:
        graph = collect_from_discovery(graph, collections["discovery"])
    if "scan" in collections:
        graph = collect_from_scan(graph, collections["scan"])
    if "services" in collections:
        graph = collect_from_services(graph, collections["services"])
    if "os_fingerprint" in collections:
        graph = collect_from_os_fingerprint(graph, collections["os_fingerprint"])

    return graph
