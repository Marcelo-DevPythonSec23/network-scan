"""Modelo de observação técnica coletada durante uma execução."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone


@dataclass(frozen=True)
class Observation:
    """Uma observação técnica coletada durante uma execução.

    Registra o que foi observado, em qual alvo, por qual módulo, com
    qual evidência e confiança. Permite correlação posterior entre
    execuções sem misturar dados de runs diferentes.
    """

    observation_id: str
    execution_id: str
    target: str
    port: int | None
    protocol: str | None
    module: str
    observation_type: str
    state: str
    evidence: str
    confidence: float | None = None
    timestamp: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    limitations: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.observation_id, str) or not self.observation_id.strip():
            raise ValueError("observation_id cannot be empty")
        if not isinstance(self.execution_id, str) or not self.execution_id.strip():
            raise ValueError("execution_id cannot be empty")
        if not isinstance(self.target, str) or not self.target.strip():
            raise ValueError("target cannot be empty")
        if self.port is not None and (
            isinstance(self.port, bool)
            or not isinstance(self.port, int)
            or not 1 <= self.port <= 65535
        ):
            raise ValueError(f"port must be between 1 and 65535: {self.port!r}")
        if not isinstance(self.module, str) or not self.module.strip():
            raise ValueError("module cannot be empty")
        if not isinstance(self.observation_type, str) or not self.observation_type.strip():
            raise ValueError("observation_type cannot be empty")
        if not isinstance(self.state, str) or not self.state.strip():
            raise ValueError("state cannot be empty")
        if not isinstance(self.evidence, str) or not self.evidence.strip():
            raise ValueError("evidence cannot be empty")
        if self.confidence is not None and (
            isinstance(self.confidence, bool)
            or not isinstance(self.confidence, (int, float))
            or not 0.0 <= self.confidence <= 1.0
        ):
            raise ValueError("confidence must be a number between 0 and 1")
        object.__setattr__(self, "limitations", tuple(self.limitations))
