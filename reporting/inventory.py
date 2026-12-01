"""Inventário consolidado de ativos e histórico de execuções.

O inventário agrega ativos observados em múltiplas execuções do scanner,
correlacionando evidências e mantendo um histórico temporal. Pode ser
serializado para JSON/CSV e usado como base para relatórios técnicos.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Literal

from reporting.models import AssetRecord, ExecutionRecord, ObservationHistory


class AssetInventory:
    """Inventário de ativos de rede observados.

    Mantém um registro consolidado por endereço IP, agregando serviços,
    portas abertas, informações de SO e contagem de observações.
    """

    def __init__(self) -> None:
        self._assets: dict[str, AssetRecord] = {}
        self._executions: list[ExecutionRecord] = []
        self._observations: list[ObservationHistory] = []

    # --- Ativos ---------------------------------------------------------

    def add_or_update_asset(
        self,
        asset_id: str,
        address: str,
        hostname: str | None = None,
        os_family: str | None = None,
        os_name: str | None = None,
        os_confidence: float | None = None,
        services: tuple[str, ...] = (),
        open_ports: tuple[int, ...] = (),
    ) -> AssetRecord:
        """Adiciona ou atualiza um ativo no inventário."""
        existing = self._assets.get(asset_id)
        if existing is None:
            record = AssetRecord(
                asset_id=asset_id,
                address=address,
                hostname=hostname,
                os_family=os_family,
                os_name=os_name,
                os_confidence=os_confidence,
                services=services,
                open_ports=open_ports,
            )
        else:
            # Mescla serviços e portas, mantendo os mais recentes.
            all_services = list(set(existing.services) | set(services))
            all_ports = list(set(existing.open_ports) | set(open_ports))
            record = AssetRecord(
                asset_id=asset_id,
                address=address,
                hostname=hostname or existing.hostname,
                os_family=os_family or existing.os_family,
                os_name=os_name or existing.os_name,
                os_confidence=os_confidence if os_confidence is not None else existing.os_confidence,
                services=tuple(all_services),
                open_ports=tuple(all_ports),
                first_seen=existing.first_seen,
                last_seen=datetime.now(timezone.utc).isoformat(),
                observation_count=existing.observation_count + 1,
                tags=existing.tags,
            )
        self._assets[asset_id] = record
        return record

    def get_asset(self, asset_id: str) -> AssetRecord | None:
        return self._assets.get(asset_id)

    def assets(self) -> list[AssetRecord]:
        return sorted(self._assets.values(), key=lambda a: a.address)

    def asset_count(self) -> int:
        return len(self._assets)

    # --- Execuções ------------------------------------------------------

    def add_execution(self, execution: ExecutionRecord) -> None:
        self._executions.append(execution)

    def executions(self) -> list[ExecutionRecord]:
        return list(self._executions)

    def execution_count(self) -> int:
        return len(self._executions)

    # --- Observações ----------------------------------------------------

    def add_observation(self, observation: ObservationHistory) -> None:
        self._observations.append(observation)

    def observations(self) -> list[ObservationHistory]:
        return list(self._observations)

    # --- Serialização ---------------------------------------------------

    def to_dict(self) -> dict:
        return {
            "assets": [
                {
                    "asset_id": a.asset_id,
                    "address": a.address,
                    "hostname": a.hostname,
                    "os_family": a.os_family,
                    "os_name": a.os_name,
                    "os_confidence": a.os_confidence,
                    "services": list(a.services),
                    "open_ports": list(a.open_ports),
                    "first_seen": a.first_seen,
                    "last_seen": a.last_seen,
                    "observation_count": a.observation_count,
                    "tags": list(a.tags),
                }
                for a in self.assets()
            ],
            "executions": [
                {
                    "execution_id": e.execution_id,
                    "started_at": e.started_at,
                    "finished_at": e.finished_at,
                    "command": e.command,
                    "target": e.target,
                    "hosts_scanned": e.hosts_scanned,
                    "ports_probed": e.ports_probed,
                    "findings_count": e.findings_count,
                    "vulnerabilities_count": e.vulnerabilities_count,
                    "status": e.status,
                    "error_message": e.error_message,
                }
                for e in self._executions
            ],
            "observations": [
                {
                    "observation_id": o.observation_id,
                    "execution_id": o.execution_id,
                    "target": o.target,
                    "observation_type": o.observation_type,
                    "state": o.state,
                    "evidence": o.evidence,
                    "confidence": o.confidence,
                    "timestamp": o.timestamp,
                }
                for o in self._observations
            ],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=2)

    def summary(self) -> str:
        lines = [
            f"Ativos no inventário: {self.asset_count()}",
            f"Execuções registradas: {self.execution_count()}",
            f"Observações: {len(self._observations)}",
            "",
            "Ativos:",
        ]
        for asset in self.assets():
            os_info = ""
            if asset.os_family:
                os_info = f" [SO: {asset.os_family}"
                if asset.os_name:
                    os_info += f" ({asset.os_name})"
                os_info += f", conf={asset.os_confidence:g}]"
            ports_str = ",".join(str(p) for p in sorted(asset.open_ports))
            lines.append(
                f"  {asset.address} ({asset.asset_id}){os_info} "
                f"portas: {ports_str or '-'} "
                f"obs: {asset.observation_count}"
            )
        return "\n".join(lines)


def generate_inventory_report(
    inventory: AssetInventory,
    output_format: Literal["text", "json", "csv"] = "text",
) -> str:
    """Gera um relatório de inventário no formato especificado."""
    if output_format == "json":
        return inventory.to_json()
    if output_format == "csv":
        lines = [
            "asset_id,address,hostname,os_family,os_name,os_confidence,"
            "services,open_ports,first_seen,last_seen,observation_count,tags"
        ]
        for asset in inventory.assets():
            lines.append(
                ",".join(
                    [
                        asset.asset_id,
                        asset.address,
                        asset.hostname or "",
                        asset.os_family or "",
                        asset.os_name or "",
                        str(asset.os_confidence) if asset.os_confidence is not None else "",
                        ";".join(asset.services),
                        ";".join(str(p) for p in asset.open_ports),
                        asset.first_seen,
                        asset.last_seen,
                        str(asset.observation_count),
                        ";".join(asset.tags),
                    ]
                )
            )
        return "\n".join(lines)
    return inventory.summary()
