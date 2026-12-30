"""Modelos de inventário de ativos e histórico de execuções.

O inventário consolida ativos observados em múltiplas execuções, correlacionando
evidências e mantendo um histórico temporal de observações.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Literal


@dataclass(frozen=True)
class AssetRecord:
    """Registro de um ativo no inventário consolidado."""

    asset_id: str
    address: str
    hostname: str | None = None
    os_family: str | None = None
    os_name: str | None = None
    os_confidence: float | None = None
    services: tuple[str, ...] = ()  # porta/protocolo observados
    open_ports: tuple[int, ...] = ()
    first_seen: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    last_seen: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    observation_count: int = 1
    tags: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.asset_id, str) or not self.asset_id.strip():
            raise ValueError("asset_id cannot be empty")
        if not isinstance(self.address, str) or not self.address.strip():
            raise ValueError("address cannot be empty")
        if self.hostname is not None and (
            not isinstance(self.hostname, str) or not self.hostname.strip()
        ):
            raise ValueError("hostname must be a non-empty string or None")
        if self.os_confidence is not None and (
            isinstance(self.os_confidence, bool)
            or not isinstance(self.os_confidence, (int, float))
            or not 0.0 <= self.os_confidence <= 1.0
        ):
            raise ValueError("os_confidence must be a number between 0 and 1")
        object.__setattr__(self, "services", tuple(self.services))
        object.__setattr__(self, "open_ports", tuple(self.open_ports))
        object.__setattr__(self, "tags", tuple(self.tags))


@dataclass(frozen=True)
class ExecutionRecord:
    """Registro de uma execução do scanner."""

    execution_id: str
    started_at: str
    finished_at: str | None = None
    command: str | None = None
    target: str | None = None
    hosts_scanned: int = 0
    ports_probed: int = 0
    findings_count: int = 0
    vulnerabilities_count: int = 0
    status: Literal["completed", "failed", "interrupted"] = "completed"
    error_message: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.execution_id, str) or not self.execution_id.strip():
            raise ValueError("execution_id cannot be empty")
        if not isinstance(self.started_at, str) or not self.started_at.strip():
            raise ValueError("started_at cannot be empty")
        if self.status not in {"completed", "failed", "interrupted"}:
            raise ValueError(f"unsupported execution status: {self.status}")


@dataclass(frozen=True)
class ObservationHistory:
    """Histórico de uma observação ao longo de múltiplas execuções."""

    observation_id: str
    execution_id: str
    target: str
    observation_type: str
    state: str
    evidence: str
    confidence: float | None = None
    timestamp: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
