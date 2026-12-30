"""Modelo de achado de segurança (finding).

Um finding representa uma condição observada que merece atenção do operador,
com evidência, nível de confiança e recomendação. Nunca afirma vulnerabilidade
confirmada sem evidência suficiente; classifica como potencial ou inconclusivo
quando a evidência não é suficiente.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Literal


FindingSeverity = Literal["info", "low", "medium", "high", "critical"]
FindingConfidence = Literal["confirmed", "probable", "possible", "inconclusive"]


@dataclass(frozen=True)
class Finding:
    """Um achado de segurança observado durante uma avaliação.

    Cada finding registra o que foi observado, em qual alvo/porta, por qual
    verificador, com qual evidência, severidade, confiança e recomendação.
    A severidade reflete o potencial impacto, não a certeza de exploração.
    """

    finding_id: str
    target: str
    port: int | None
    protocol: str | None
    check_id: str
    title: str
    description: str
    severity: FindingSeverity
    confidence: FindingConfidence
    evidence: str
    recommendation: str
    timestamp: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    limitations: tuple[str, ...] = ()

    SEVERITIES = ("info", "low", "medium", "high", "critical")
    CONFIDENCES = ("confirmed", "probable", "possible", "inconclusive")

    def __post_init__(self) -> None:
        if not isinstance(self.finding_id, str) or not self.finding_id.strip():
            raise ValueError("finding_id cannot be empty")
        if not isinstance(self.target, str) or not self.target.strip():
            raise ValueError("target cannot be empty")
        if self.port is not None and (
            isinstance(self.port, bool)
            or not isinstance(self.port, int)
            or not 1 <= self.port <= 65535
        ):
            raise ValueError(f"port must be between 1 and 65535: {self.port!r}")
        if not isinstance(self.check_id, str) or not self.check_id.strip():
            raise ValueError("check_id cannot be empty")
        if not isinstance(self.title, str) or not self.title.strip():
            raise ValueError("title cannot be empty")
        if not isinstance(self.description, str) or not self.description.strip():
            raise ValueError("description cannot be empty")
        if self.severity not in self.SEVERITIES:
            raise ValueError(f"unsupported severity: {self.severity}")
        if self.confidence not in self.CONFIDENCES:
            raise ValueError(f"unsupported confidence: {self.confidence}")
        if not isinstance(self.evidence, str) or not self.evidence.strip():
            raise ValueError("evidence cannot be empty")
        if not isinstance(self.recommendation, str) or not self.recommendation.strip():
            raise ValueError("recommendation cannot be empty")
        object.__setattr__(self, "limitations", tuple(self.limitations))
