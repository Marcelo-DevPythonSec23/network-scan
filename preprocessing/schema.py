"""Schema canônico: o que cada campo é e quais podem ser transformados.

Só campos contínuos e discretos aceitam transformação numérica. Portas, IPs,
flags, códigos e instantes têm significado que a escala destruiria.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from preprocessing.errors import PreprocessingError


class FieldKind(str, Enum):
    CONTINUOUS = "continuous"
    DISCRETE = "discrete"
    CATEGORICAL = "categorical"
    IDENTIFIER = "identifier"
    TEMPORAL = "temporal"
    BOOLEAN = "boolean"
    STRUCTURAL = "structural"


TRANSFORMABLE = frozenset({FieldKind.CONTINUOUS, FieldKind.DISCRETE})


@dataclass(frozen=True)
class Schema:
    schema_id: str
    fields: dict[str, FieldKind]

    def require_transformable(self, name: str) -> None:
        kind = self.fields.get(name)
        if kind is None:
            raise PreprocessingError(f"campo {name!r} não existe no schema {self.schema_id}")
        if kind not in TRANSFORMABLE:
            raise PreprocessingError(
                f"campo {name!r} é {kind.value}: não recebe transformação numérica")

    def to_dict(self) -> dict:
        return {"id": self.schema_id,
                "fields": {name: kind.value for name, kind in self.fields.items()}}


def _schema(schema_id: str, **groups: str) -> Schema:
    fields = {name: FieldKind(kind) for kind, names in groups.items() for name in names.split()}
    return Schema(schema_id, fields)


BUILTIN = {schema.schema_id: schema for schema in (
    _schema(
        "traffic.flow/1",
        identifier="key src_ip src_port dst_ip dst_port",
        categorical="protocol service application state",
        temporal="first_seen last_seen",
        continuous="duration_seconds bytes_per_second packets_per_second handshake_seconds",
        discrete=("packet_count bytes_total packets_a_to_b bytes_a_to_b packets_b_to_a "
                  "bytes_b_to_a retransmissions out_of_order tcp_resets"),
        boolean="incomplete_handshake",
    ),
    _schema("traffic.packet/1", identifier="index", temporal="timestamp",
            discrete="captured_length length"),
    _schema("traffic.host/1", identifier="address", temporal="first_seen last_seen",
            discrete="connections packets bytes retransmissions resets"),
    _schema("traffic.interval/1", temporal="bucket_start", structural="bucket_seconds",
            discrete="packets bytes tcp udp dns http"),
)}


def parse_schema(value: object) -> Schema:
    """Aceita o identificador de um schema conhecido ou ``{"id", "fields"}``."""
    if isinstance(value, str):
        if value not in BUILTIN:
            raise PreprocessingError(
                f"schema desconhecido {value!r} (conhecidos: {', '.join(BUILTIN)})")
        return BUILTIN[value]
    if not isinstance(value, dict) or set(value) != {"id", "fields"}:
        raise PreprocessingError("schema: use um identificador ou {\"id\", \"fields\"}")
    schema_id, fields = value["id"], value["fields"]
    if not isinstance(schema_id, str) or not schema_id or not isinstance(fields, dict) or not fields:
        raise PreprocessingError("schema: id e fields são obrigatórios")
    try:
        parsed = {str(name): FieldKind(kind) for name, kind in fields.items()}
    except ValueError:
        kinds = ", ".join(kind.value for kind in FieldKind)
        raise PreprocessingError(f"schema: tipo de campo inválido (use {kinds})") from None
    if schema_id in BUILTIN and parsed != BUILTIN[schema_id].fields:
        raise PreprocessingError(f"schema: {schema_id} é reservado e tem outra definição")
    return Schema(schema_id, parsed)
