"""Representação de grafo de topologia de rede.

O grafo mantém ativos (nós) e relações (arestas) observadas durante
execuções do scanner. É intencionalmente simples: nenhuma biblioteca
externamente, apenas estruturas de dados da biblioteca padrão. O grafo
permite serialização para JSON/CSV e exibição em texto.
"""

from __future__ import annotations

import json
from collections import defaultdict
from typing import Literal

from models.asset import Asset
from models.relationship import Relationship
from models.observation import Observation


class TopologyGraph:
    """Grafo não direcionado de ativos e relações de rede.

    Ativos são indexados por asset_id. Relações são armazenadas como
    lista e também indexadas por origem e destino para navegação rápida.
    """

    def __init__(self) -> None:
        self._assets: dict[str, Asset] = {}
        self._relationships: dict[str, Relationship] = {}
        self._by_source: dict[str, list[str]] = defaultdict(list)
        self._by_target: dict[str, list[str]] = defaultdict(list)

    # --- Ativos ---------------------------------------------------------

    def add_asset(self, asset: Asset) -> None:
        """Adiciona ou atualiza um ativo no grafo."""
        if not isinstance(asset, Asset):
            raise TypeError("asset must be an Asset instance")
        self._assets[asset.asset_id] = asset

    def get_asset(self, asset_id: str) -> Asset | None:
        return self._assets.get(asset_id)

    def assets(self) -> list[Asset]:
        return list(self._assets.values())

    def asset_count(self) -> int:
        return len(self._assets)

    # --- Relações -------------------------------------------------------

    def add_relationship(self, relationship: Relationship) -> None:
        """Adiciona uma relação ao grafo, atualizando last_seen se já existir."""
        if not isinstance(relationship, Relationship):
            raise TypeError("relationship must be a Relationship instance")
        rel_id = relationship.relationship_id
        if rel_id in self._relationships:
            existing = self._relationships[rel_id]
            # Atualiza apenas last_seen; mantém a evidência original.
            updated = Relationship(
                relationship_id=rel_id,
                source_asset_id=existing.source_asset_id,
                target_asset_id=existing.target_asset_id,
                type=existing.type,
                evidence=existing.evidence,
                method=existing.method,
                confidence=existing.confidence,
                first_seen=existing.first_seen,
                last_seen=relationship.last_seen,
            )
            self._relationships[rel_id] = updated
        else:
            self._relationships[rel_id] = relationship
            self._by_source[relationship.source_asset_id].append(rel_id)
            self._by_target[relationship.target_asset_id].append(rel_id)

    def get_relationship(self, relationship_id: str) -> Relationship | None:
        return self._relationships.get(relationship_id)

    def relationships(self) -> list[Relationship]:
        return list(self._relationships.values())

    def relationship_count(self) -> int:
        return len(self._relationships)

    def relationships_from(self, asset_id: str) -> list[Relationship]:
        return [
            self._relationships[rid]
            for rid in self._by_source.get(asset_id, [])
            if rid in self._relationships
        ]

    def relationships_to(self, asset_id: str) -> list[Relationship]:
        return [
            self._relationships[rid]
            for rid in self._by_target.get(asset_id, [])
            if rid in self._relationships
        ]

    # --- Vizinhos -------------------------------------------------------

    def neighbors(self, asset_id: str) -> list[str]:
        """Retorna os IDs dos ativos diretamente conectados ao dado."""
        neighbor_ids: set[str] = set()
        for rel in self.relationships_from(asset_id):
            neighbor_ids.add(rel.target_asset_id)
        for rel in self.relationships_to(asset_id):
            neighbor_ids.add(rel.source_asset_id)
        return sorted(neighbor_ids)

    # --- Serialização ---------------------------------------------------

    def to_dict(self) -> dict[str, object]:
        return {
            "assets": [
                {
                    "asset_id": a.asset_id,
                    "address": a.address,
                    "hostname": a.hostname,
                    "os_family": a.os_family,
                    "os_name": a.os_name,
                    "os_confidence": a.os_confidence,
                    "first_seen": a.first_seen,
                    "last_seen": a.last_seen,
                    "tags": list(a.tags),
                }
                for a in self.assets()
            ],
            "relationships": [
                {
                    "relationship_id": r.relationship_id,
                    "source_asset_id": r.source_asset_id,
                    "target_asset_id": r.target_asset_id,
                    "type": r.type,
                    "evidence": r.evidence,
                    "method": r.method,
                    "confidence": r.confidence,
                    "first_seen": r.first_seen,
                    "last_seen": r.last_seen,
                }
                for r in self.relationships()
            ],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=indent)

    def summary(self) -> str:
        lines: list[str] = [
            f"Ativos: {self.asset_count()}",
            f"Relacionamentos: {self.relationship_count()}",
            "",
        ]
        for asset in self.assets():
            lines.append(f"  {asset.address} ({asset.asset_id})")
            if asset.os_family:
                lines.append(
                    f"    SO: {asset.os_family}"
                    + (f" ({asset.os_name})" if asset.os_name else "")
                    + f" (conf={asset.os_confidence:g})"
                )
            for rel in self.relationships_from(asset.asset_id):
                target = self.get_asset(rel.target_asset_id)
                target_addr = target.address if target else rel.target_asset_id
                lines.append(
                    f"    --[{rel.type}]--> {target_addr} "
                    f"(conf={rel.confidence:g}, {rel.evidence})"
                )
            lines.append("")
        return "\n".join(lines).rstrip()


def build_topology_from_scan_results(
    graph: TopologyGraph,
    execution_id: str,
    scan_results: list[tuple[str, int, str, str | None, str | None]],
    host_results: list[tuple[str, str, int | None, str]],
    service_results: list[tuple[str, int, str, str | None, str | None, list[tuple[str, str]], tuple[str, ...]]],
    os_results: list[tuple[str, str, str | None, str | None, float | None, tuple[tuple[str, str], ...]]],
) -> TopologyGraph:
    """Correlaciona resultados de scan/discover/services/os-fingerprint no grafo.

    Cada parâmetro é uma lista de tuplas simples (não depende dos modelos de
    resultado dos comandos, para manter o módulo topology desacoplado).
    """
    # Índice de endereço -> asset_id para reutilizar ativos.
    address_to_asset: dict[str, str] = {}

    # --- Hosts descobertos (discover) ----------------------------------
    for address, state, port, evidence in host_results:
        asset_id = f"host:{address}"
        graph.add_asset(
            Asset(
                asset_id=asset_id,
                address=address,
                os_family=None,
                os_name=None,
                os_confidence=None,
            )
        )
        address_to_asset[address] = asset_id

        # Relação host->porta (quando há porta associada).
        if port is not None:
            port_asset_id = f"port:{address}:{port}"
            graph.add_asset(
                Asset(
                    asset_id=port_asset_id,
                    address=f"{address}:{port}",
                    tags=("port",),
                )
            )
            graph.add_relationship(
                Relationship(
                    relationship_id=f"rel:{asset_id}:hosts-port:{port}",
                    source_asset_id=asset_id,
                    target_asset_id=port_asset_id,
                    type="hosts-service",
                    evidence=evidence,
                    method="tcp-connect",
                    confidence=0.9,
                )
            )

    # --- Resultados de scan --------------------------------------------
    for address, port, state, reason, detail in scan_results:
        asset_id = f"host:{address}"
        if asset_id not in graph._assets:
            graph.add_asset(
                Asset(asset_id=asset_id, address=address)
            )
            address_to_asset[address] = asset_id

        port_asset_id = f"port:{address}:{port}"
        graph.add_asset(
            Asset(
                asset_id=port_asset_id,
                address=f"{address}:{port}",
                tags=("port",),
            )
        )
        evidence = f"TCP/{port} {state}" + (f" ({reason})" if reason else "")
        graph.add_relationship(
            Relationship(
                relationship_id=f"rel:{asset_id}:scan-port:{port}",
                source_asset_id=asset_id,
                target_asset_id=port_asset_id,
                type="hosts-service",
                evidence=evidence,
                method="port-scan",
                confidence=0.8 if state == "open" else 0.5,
            )
        )

    # --- Identificação de serviços -------------------------------------
    for address, port, state, service, confidence, evidence_items, limitations in service_results:
        asset_id = f"host:{address}"
        if asset_id not in graph._assets:
            graph.add_asset(
                Asset(asset_id=asset_id, address=address)
            )
            address_to_asset[address] = asset_id

        port_asset_id = f"port:{address}:{port}"
        graph.add_asset(
            Asset(
                asset_id=port_asset_id,
                address=f"{address}:{port}",
                tags=("port", "service"),
            )
        )
        ev = "; ".join(f"{m}: {o}" for m, o in evidence_items)
        conf = (
            0.9 if confidence == "high" else 0.7 if confidence == "medium" else 0.0
        )
        graph.add_relationship(
            Relationship(
                relationship_id=f"rel:{asset_id}:service-port:{port}",
                source_asset_id=asset_id,
                target_asset_id=port_asset_id,
                type="hosts-service",
                evidence=ev or f"TCP/{port} {state}",
                method="banner-identification",
                confidence=conf,
            )
        )

    # --- Fingerprint de SO ---------------------------------------------
    for address, status, family, name, confidence, evidence_items in os_results:
        asset_id = f"host:{address}"
        if asset_id not in graph._assets:
            graph.add_asset(
                Asset(asset_id=asset_id, address=address)
            )
            address_to_asset[address] = asset_id

        current = graph.get_asset(asset_id)
        graph.add_asset(
            Asset(
                asset_id=asset_id,
                address=address,
                hostname=current.hostname if current else None,
                os_family=family,
                os_name=name,
                os_confidence=confidence,
            )
        )
        ev = "; ".join(f"{m}: {o}" for m, o in evidence_items)
        if status != "unknown":
            graph.add_relationship(
                Relationship(
                    relationship_id=f"rel:{asset_id}:os-fingerprint",
                    source_asset_id=asset_id,
                    target_asset_id=f"os:{family or 'unknown'}",
                    type="shares-os",
                    evidence=ev or f"TCP fingerprint {status}",
                    method="passive-tcp-banner",
                    confidence=confidence or 0.0,
                )
            )

    # --- Relações same-network -----------------------------------------
    addresses = sorted(address_to_asset.keys())
    for i, addr_a in enumerate(addresses):
        for addr_b in addresses[i + 1 :]:
            # Mesmo /24 considerado mesma rede local.
            if _same_network(addr_a, addr_b):
                graph.add_relationship(
                    Relationship(
                        relationship_id=(
                            f"rel:{address_to_asset[addr_a]}:same-network:"
                            f"{address_to_asset[addr_b]}"
                        ),
                        source_asset_id=address_to_asset[addr_a],
                        target_asset_id=address_to_asset[addr_b],
                        type="same-network",
                        evidence=f"Same /24 network ({_network24(addr_a)})",
                        method="cidr-correlation",
                        confidence=0.6,
                    )
                )

    return graph


def _network24(address: str) -> str:
    parts = address.split(".")
    return ".".join(parts[:3]) + ".0/24"


def _same_network(addr_a: str, addr_b: str) -> bool:
    return _network24(addr_a) == _network24(addr_b)
