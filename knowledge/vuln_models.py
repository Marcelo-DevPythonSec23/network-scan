"""Modelos de dados da base de inteligencia de vulnerabilidades.

Segue o mesmo estilo dos modelos existentes em ``knowledge/models.py``:
dataclasses ``frozen`` com validacao em ``__post_init__`` e constantes
compartilhadas, para que CLI e camada de dados nao divirjam.

Os modelos preservam a distincao entre dados oficialmente publicados, dados
de fontes secundarias, dados inferidos e dados nao verificados
(``AGENTS.md`` §5). O campo ``verification_status`` nunca permite que uma
inferencia seja apresentada como fato oficial.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Literal


# ---------------------------------------------------------------------------
# Invariantes compartilhadas (fonte unica, espelhando VAL3H-003)
# ---------------------------------------------------------------------------

CVE_ID_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")

MAX_NAME_LENGTH = 200
MAX_DESCRIPTION_LENGTH = 4000
MAX_REFERENCE_URL_LENGTH = 500

Severity = Literal["critical", "high", "medium", "low", "info", "unknown"]
SEVERITIES = ("critical", "high", "medium", "low", "info", "unknown")

VerificationStatus = Literal[
    "official",      # dado publicado pela fonte primaria (CNA/fabricante)
    "secondary",     # obtido de fonte secundaria confiavel
    "inferred",      # inferencia tecnica do scanner, nao publicada
    "unverified",    # ainda nao verificado
]
VERIFICATION_STATUSES = ("official", "secondary", "inferred", "unverified")

ExploitationStatus = Literal[
    "known_exploited",   # exploracao confirmada (ex: CISA KEV)
    "poc_available",     # prova de conceito publica
    "none_observed",     # nao observada
    "unknown",           # nao verificado
]
EXPLOITATION_STATUSES = (
    "known_exploited",
    "poc_available",
    "none_observed",
    "unknown",
)

RemoteDetection = Literal[
    "possible",        # indicios remotamente observaveis
    "not_detectable",  # nao detectavel remotamente
    "inconclusive",    # nao se pode afirmar
]
REMOTE_DETECTIONS = ("possible", "not_detectable", "inconclusive")

REFERENCE_KINDS = ("cve", "advisory", "patch", "documentation", "other")


def _validate_cve_id(cve_id: str) -> None:
    if not isinstance(cve_id, str) or not CVE_ID_PATTERN.fullmatch(cve_id):
        raise ValueError(
            f"CVE ID must match CVE-YYYY-NNNN+ (4 to 19 digits): {cve_id!r}"
        )


def _validate_cvss(cvss: float | None) -> None:
    if cvss is None:
        return
    if isinstance(cvss, bool) or not isinstance(cvss, (int, float)):
        raise ValueError(f"cvss must be a number or None: {cvss!r}")
    if not 0.0 <= float(cvss) <= 10.0:
        raise ValueError(f"cvss must be between 0.0 and 10.0: {cvss!r}")


def _validate_iso_date(value: str | None, field_name: str) -> None:
    if value is None:
        return
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string or None")
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(
            f"{field_name} must be an ISO-8601 date: {value!r}"
        ) from exc


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


# ---------------------------------------------------------------------------
# Entidades do modelo (§3.1)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class VulnerabilityReference:
    """Referencia oficial a uma fonte primaria do registro da vulnerabilidade."""

    url: str
    kind: Literal["cve", "advisory", "patch", "documentation", "other"] = "other"
    label: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.url, str) or not self.url.strip():
            raise ValueError("reference url cannot be empty")
        if len(self.url) > MAX_REFERENCE_URL_LENGTH:
            raise ValueError(
                f"reference url must be at most {MAX_REFERENCE_URL_LENGTH} chars"
            )
        if not re.match(r"^https?://", self.url.strip()):
            raise ValueError("reference url must start with http:// or https://")
        if self.kind not in REFERENCE_KINDS:
            raise ValueError(f"unsupported reference kind: {self.kind}")
        object.__setattr__(self, "label", self.label[:100])


@dataclass(frozen=True)
class AffectedProduct:
    """Produto (fabricante + produto + componente) afetado por uma CVE."""

    vendor: str
    product: str
    component: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.vendor, str) or not self.vendor.strip():
            raise ValueError("vendor cannot be empty")
        if not isinstance(self.product, str) or not self.product.strip():
            raise ValueError("product cannot be empty")
        object.__setattr__(self, "vendor", self.vendor.strip()[:100])
        object.__setattr__(self, "product", self.product.strip()[:100])
        object.__setattr__(self, "component", (self.component or "").strip()[:100])


@dataclass(frozen=True)
class AffectedVersion:
    """Faixa de versoes afetadas, preservando o contexto de cada limite."""

    product: AffectedProduct
    version_spec: str
    context: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.product, AffectedProduct):
            raise TypeError("product must be an AffectedProduct")
        if not isinstance(self.version_spec, str) or not self.version_spec.strip():
            raise ValueError("version_spec cannot be empty")
        object.__setattr__(self, "version_spec", self.version_spec.strip()[:200])
        object.__setattr__(self, "context", (self.context or "").strip()[:500])


@dataclass(frozen=True)
class FixedVersion:
    """Versao corrigida, com nota sobre backports quando conhecida."""

    product: AffectedProduct
    version_spec: str
    backport_note: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.product, AffectedProduct):
            raise TypeError("product must be an AffectedProduct")
        if not isinstance(self.version_spec, str) or not self.version_spec.strip():
            raise ValueError("version_spec cannot be empty")
        object.__setattr__(self, "version_spec", self.version_spec.strip()[:200])
        object.__setattr__(self, "backport_note", (self.backport_note or "").strip()[:500])


@dataclass(frozen=True)
class VulnerabilityCondition:
    """Pre-condicao necessaria para a vulnerabilidade ser exploravel.

    Condicoes permitem que o motor de avaliacao (§6) diferencie exposicao de
    confirmacao: uma porta aberta nao satisfaz, por exemplo, a exigencia de uma
    diretiva de configuracao especifica.
    """

    description: str
    requires_authenticated_access: bool = False
    requires_specific_config: bool = False
    config_example: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.description, str) or not self.description.strip():
            raise ValueError("condition description cannot be empty")
        object.__setattr__(self, "description", self.description.strip()[:500])
        object.__setattr__(self, "config_example", (self.config_example or "").strip()[:500])


@dataclass(frozen=True)
class DetectionMethod:
    """Metodo de deteccao aplicavel ao Network Scanner, com suas limitacoes."""

    name: str
    description: str
    remote_detection: RemoteDetection
    requires_authenticated_inventory: bool = False
    requires_lab_validation: bool = False
    limitations: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name.strip():
            raise ValueError("detection method name cannot be empty")
        if not isinstance(self.description, str) or not self.description.strip():
            raise ValueError("detection method description cannot be empty")
        if self.remote_detection not in REMOTE_DETECTIONS:
            raise ValueError(
                f"remote_detection must be one of {REMOTE_DETECTIONS}: "
                f"{self.remote_detection!r}"
            )
        object.__setattr__(self, "name", self.name.strip()[:100])
        object.__setattr__(self, "description", self.description.strip()[:1000])
        object.__setattr__(self, "limitations", tuple(self.limitations))


@dataclass(frozen=True)
class VulnerabilitySource:
    """Origem rastreavel do registro (fonte primaria, secundaria ou inferida)."""

    kind: VerificationStatus
    description: str
    retrieved_at: str = field(default_factory=_utc_now_iso)

    def __post_init__(self) -> None:
        if self.kind not in VERIFICATION_STATUSES:
            raise ValueError(
                f"source kind must be one of {VERIFICATION_STATUSES}: {self.kind!r}"
            )
        if not isinstance(self.description, str) or not self.description.strip():
            raise ValueError("source description cannot be empty")
        _validate_iso_date(self.retrieved_at, "retrieved_at")
        object.__setattr__(self, "description", self.description.strip()[:300])


@dataclass(frozen=True)
class Vulnerability:
    """Registro principal de vulnerabilidade na base de inteligencia.

    ``source`` impede que dados inferidos sejam apresentados como fatos
    oficiais (``AGENTS.md`` §5). ``cvss``/``cvss_vector`` sao opcionais: a
    ausencia de dados nao e preenchida com suposicao (§3.3).
    """

    cve_id: str
    name: str
    description: str
    published_date: str | None
    updated_date: str | None
    severity: Severity
    cvss: float | None
    cvss_vector: str | None
    cwe: str | None
    vendor: str
    product: str
    component: str
    affected_versions: tuple[AffectedVersion, ...]
    fixed_versions: tuple[FixedVersion, ...]
    conditions: tuple[VulnerabilityCondition, ...]
    impact: str
    categories: tuple[str, ...]
    protocols: tuple[str, ...]
    remote_detection: RemoteDetection
    exploitation_status: ExploitationStatus
    known_exploited: bool
    detection_methods: tuple[DetectionMethod, ...]
    limitations: tuple[str, ...]
    references: tuple[VulnerabilityReference, ...]
    source: VulnerabilitySource
    inserted_at: str = field(default_factory=_utc_now_iso)
    last_validated_at: str = field(default_factory=_utc_now_iso)

    def __post_init__(self) -> None:
        _validate_cve_id(self.cve_id)
        _validate_iso_date(self.published_date, "published_date")
        _validate_iso_date(self.updated_date, "updated_date")
        _validate_iso_date(self.inserted_at, "inserted_at")
        _validate_iso_date(self.last_validated_at, "last_validated_at")
        _validate_cvss(self.cvss)

        if not isinstance(self.name, str) or not self.name.strip():
            raise ValueError("name cannot be empty")
        if len(self.name) > MAX_NAME_LENGTH:
            raise ValueError(f"name must be at most {MAX_NAME_LENGTH} chars")
        if not isinstance(self.description, str) or not self.description.strip():
            raise ValueError("description cannot be empty")
        if len(self.description) > MAX_DESCRIPTION_LENGTH:
            raise ValueError(
                f"description must be at most {MAX_DESCRIPTION_LENGTH} chars"
            )
        if self.severity not in SEVERITIES:
            raise ValueError(
                f"severity must be one of {SEVERITIES}: {self.severity!r}"
            )
        if not isinstance(self.vendor, str) or not self.vendor.strip():
            raise ValueError("vendor cannot be empty")
        if not isinstance(self.product, str) or not self.product.strip():
            raise ValueError("product cannot be empty")
        if not isinstance(self.impact, str) or not self.impact.strip():
            raise ValueError("impact cannot be empty")
        if self.remote_detection not in REMOTE_DETECTIONS:
            raise ValueError(f"remote_detection must be one of {REMOTE_DETECTIONS}")
        if self.exploitation_status not in EXPLOITATION_STATUSES:
            raise ValueError(
                f"exploitation_status must be one of {EXPLOITATION_STATUSES}"
            )
        if not isinstance(self.source, VulnerabilitySource):
            raise TypeError("source must be a VulnerabilitySource")
        if self.cwe is not None and not re.fullmatch(
            r"CWE-[0-9]{1,7}", self.cwe.strip()
        ):
            raise ValueError(f"cwe must match CWE-NNNN or None: {self.cwe!r}")

        for field_name in (
            "affected_versions",
            "fixed_versions",
            "conditions",
            "categories",
            "protocols",
            "detection_methods",
            "limitations",
            "references",
        ):
            object.__setattr__(self, field_name, tuple(getattr(self, field_name)))

        if not self.references:
            raise ValueError(
                "a vulnerability record needs at least one reference "
                "(AGENTS.md §3.3: registros sem origem rastreavel sao invalidos)"
            )
