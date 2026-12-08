"""Modelo de relação entre dois ativos de rede."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Literal


@dataclass(frozen=True)
class Relationship:
    """Uma relação observada entre dois ativos.

    A relação pode ser de conectividade (A acessa B), de associação
    (serviço pertence a host) ou de similaridade (dois hosts compartilham
    características). Sempre registra evidência, método e confiança.
    """

    relationship_id: str
    source_asset_id: str
    target_asset_id: str
    type: Literal["connects-to", "hosts-service", "shares-os", "same-network"]
    evidence: str
    method: str
    confidence: float
    first_seen: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    last_seen: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    RELATIONSHIP_TYPES = ("connects-to", "hosts-service", "shares-os", "same-network")

    def __post_init__(self) -> None:
        if not isinstance(self.relationship_id, str) or not self.relationship_id.strip():
            raise ValueError("relationship_id cannot be empty")
        if not isinstance(self.source_asset_id, str) or not self.source_asset_id.strip():
            raise ValueError("source_asset_id cannot be empty")
        if not isinstance(self.target_asset_id, str) or not self.target_asset_id.strip():
            raise ValueError("target_asset_id cannot be empty")
        if self.type not in self.RELATIONSHIP_TYPES:
            raise ValueError(f"unsupported relationship type: {self.type}")
        if not isinstance(self.evidence, str) or not self.evidence.strip():
            raise ValueError("evidence cannot be empty")
        if not isinstance(self.method, str) or not self.method.strip():
            raise ValueError("method cannot be empty")
        if (
            isinstance(self.confidence, bool)
            or not isinstance(self.confidence, (int, float))
            or not 0.0 <= self.confidence <= 1.0
        ):
            raise ValueError("confidence must be a number between 0 and 1")
