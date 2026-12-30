"""Motor de avaliacao de vulnerabilidades baseado em evidencias.

O motor **nao** associa uma porta aberta a uma CVE (AGENTS.md §6). Ele
compara a evidencia coletada (servico, produto, versao observada, condicoes
verificaveis e metodo de coleta) com os registros validados da base e
classifica o resultado em um dos estados:

- ``POSSIBLE``: indicacao compativel, mas insuficiente.
- ``CONFIRMED``: evidencia suficiente conforme criterios documentados.
- ``NOT_AFFECTED``: evidencias demonstram que as condicoes nao se aplicam.
- ``PATCHED``: evidencia confiavel de correcao instalada.
- ``INCONCLUSIVE``: dados insuficientes para concluir.

Uma versao observada dentro da faixa afetada **nao** produz ``CONFIRMED``
quando a coleta e remota e o produto admite backport de correcoes
(AGENTS.md §6.1).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Literal

from knowledge.vuln_repository import VulnerabilityRepository


AssessmentState = Literal[
    "POSSIBLE", "CONFIRMED", "NOT_AFFECTED", "PATCHED", "INCONCLUSIVE"
]
ASSESSMENT_STATES = (
    "POSSIBLE", "CONFIRMED", "NOT_AFFECTED", "PATCHED", "INCONCLUSIVE",
)

EvidenceReliability = Literal["authenticated", "remote", "inferred"]
EVIDENCE_RELIABILITY = ("authenticated", "remote", "inferred")


@dataclass(frozen=True)
class VulnerabilityEvidence:
    """Evidencia coletada pelo scanner sobre um alvo especifico."""

    target: str
    port: int
    product: str | None = None
    vendor: str | None = None
    observed_version: str | None = None
    service: str | None = None
    conditions_observed: tuple[str, ...] = ()
    conditions_not_observed: tuple[str, ...] = ()
    method: str = ""
    reliability: EvidenceReliability = "remote"

    def __post_init__(self) -> None:
        if not isinstance(self.target, str) or not self.target.strip():
            raise ValueError("evidence target cannot be empty")
        if isinstance(self.port, bool) or not isinstance(self.port, int):
            raise ValueError("evidence port must be an integer")
        if self.reliability not in EVIDENCE_RELIABILITY:
            raise ValueError(
                f"reliability must be one of {EVIDENCE_RELIABILITY}: "
                f"{self.reliability!r}"
            )
        object.__setattr__(self, "conditions_observed", tuple(self.conditions_observed))
        object.__setattr__(
            self, "conditions_not_observed", tuple(self.conditions_not_observed)
        )


@dataclass(frozen=True)
class VulnerabilityAssessment:
    """Resultado da avaliacao de uma evidencia contra um registro da base."""

    cve_id: str
    state: AssessmentState
    justification: str
    evidence: VulnerabilityEvidence
    assessed_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def __post_init__(self) -> None:
        if self.state not in ASSESSMENT_STATES:
            raise ValueError(
                f"state must be one of {ASSESSMENT_STATES}: {self.state!r}"
            )
        if not isinstance(self.justification, str) or not self.justification.strip():
            raise ValueError("justification cannot be empty")


def _version_key(version: str) -> tuple[int, ...] | None:
    """Convert a dotted version (e.g. 9.7p1, 8.5p1, 4.21.9) to a tuple."""
    if not isinstance(version, str):
        return None
    numbers = re.findall(r"\d+", version)
    if not numbers:
        return None
    return tuple(int(number) for number in numbers[:6])


def _parse_spec(version_spec: str) -> tuple[tuple[int, ...] | None, tuple[int, ...] | None]:
    """Parse a spec like '>= 8.5p1, <= 9.7p1' or '< 1.27.0' into bounds."""
    lower: tuple[int, ...] | None = None
    upper: tuple[int, ...] | None = None
    for part in version_spec.split(","):
        part = part.strip()
        if not part:
            continue
        match = re.match(r"(>=|<=|>|<)?\s*([0-9][0-9.]*[a-z0-9]*)", part)
        if not match:
            continue
        operator = match.group(1) or "=="
        key = _version_key(match.group(2))
        if key is None:
            continue
        if operator in (">", ">="):
            lower = key if lower is None or key > lower else lower
        elif operator in ("<", "<="):
            upper = key if upper is None or key < upper else upper
        else:
            lower = upper = key
    return lower, upper


def _within(version: str, version_spec: str) -> bool | None:
    """Return True/False when the version can be placed in the spec, else None."""
    key = _version_key(version)
    if key is None:
        return None
    lower, upper = _parse_spec(version_spec)
    if lower is not None and key < lower:
        return False
    if upper is not None and key > upper:
        return False
    if lower is None and upper is None:
        return None
    return True


def assess_vulnerability(
    evidence: VulnerabilityEvidence,
    repository: VulnerabilityRepository,
    cve_id: str,
) -> VulnerabilityAssessment:
    """Assess one piece of evidence against one stored CVE record."""
    record = repository.get_vulnerability(cve_id)

    # Produto divergente: a evidencia nao se aplica a este registro.
    if evidence.product and record["product"] != evidence.product:
        return VulnerabilityAssessment(
            cve_id=cve_id,
            state="NOT_AFFECTED",
            justification=(
                f"observed product {evidence.product!r} differs from the "
                f"recorded product {record['product']!r}; evidence does not "
                "apply to this CVE"
            ),
            evidence=evidence,
        )

    # Condicoes explicitamente nao observadas podem descartar o achado.
    unsatisfied = tuple(
        condition
        for condition in evidence.conditions_not_observed
        if condition in {
            item["description"] for item in record["conditions"]
        }
        or condition in {"wins support", "wins hook", "server role"}
    )
    if unsatisfied:
        return VulnerabilityAssessment(
            cve_id=cve_id,
            state="NOT_AFFECTED",
            justification=(
                "recorded preconditions were observed absent: "
                + ", ".join(unsatisfied)
            ),
            evidence=evidence,
        )

    # Sem versao observada nao ha como comparar faixas.
    if not evidence.observed_version:
        return VulnerabilityAssessment(
            cve_id=cve_id,
            state="INCONCLUSIVE",
            justification=(
                "no version was observed; a port state or service banner alone "
                "does not place the target in an affected range "
                "(AGENTS.md §6: exposure is not confirmation)"
            ),
            evidence=evidence,
        )

    affected_specs = [item["version_spec"] for item in record["affected_versions"]]
    fixed_specs = [item["version_spec"] for item in record["fixed_versions"]]

    # Versao corrigida observada: indicacao de correcao instalada.
    for spec in fixed_specs:
        if _within(evidence.observed_version, spec) is True:
            return VulnerabilityAssessment(
                cve_id=cve_id,
                state="PATCHED",
                justification=(
                    f"observed version {evidence.observed_version!r} is at or "
                    f"above the recorded fixed version {spec!r}"
                ),
                evidence=evidence,
            )

    # Versao fora de todas as faixas afetadas.
    in_affected = [
        spec for spec in affected_specs
        if _within(evidence.observed_version, spec) is not False
    ]
    if affected_specs and not in_affected:
        return VulnerabilityAssessment(
            cve_id=cve_id,
            state="NOT_AFFECTED",
            justification=(
                f"observed version {evidence.observed_version!r} does not fall "
                f"in the recorded affected range(s): "
                + ", ".join(affected_specs)
            ),
            evidence=evidence,
        )

    # Versao aparentemente afetada.
    if evidence.reliability == "authenticated":
        return VulnerabilityAssessment(
            cve_id=cve_id,
            state="CONFIRMED",
            justification=(
                f"authenticated inventory reports version "
                f"{evidence.observed_version!r}, which falls in the affected "
                f"range(s): " + ", ".join(affected_specs)
            ),
            evidence=evidence,
        )

    return VulnerabilityAssessment(
        cve_id=cve_id,
        state="POSSIBLE",
        justification=(
            f"remote evidence reports version "
            f"{evidence.observed_version!r}, compatible with the affected "
            f"range(s): " + ", ".join(affected_specs) + "; a remote banner "
            "does not exclude a backported fix, so the state is not CONFIRMED "
            "(AGENTS.md §6.1)"
        ),
        evidence=evidence,
    )


def assess_target(
    evidence: VulnerabilityEvidence,
    repository: VulnerabilityRepository,
) -> list[VulnerabilityAssessment]:
    """Assess one piece of evidence against every record in the base."""
    records = repository.search_vulnerabilities(
        product=evidence.product, limit=100
    )
    if not records:
        return []
    return [
        assess_vulnerability(evidence, repository, record["cve_id"])
        for record in records
    ]
