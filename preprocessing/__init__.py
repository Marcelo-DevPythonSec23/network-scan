"""Pré-processamento determinístico de métricas: transformação e escalonamento.

Camada independente e opcional, somente com a biblioteca padrão. Não faz
aprendizado de máquina nem detecção de anomalias. Ver ``docs/PREPROCESSING.md``.
"""

from preprocessing.base import Transformer, algorithms, create, register
from preprocessing.errors import NotFittedError, PreprocessingError
from preprocessing.pipeline import Pipeline
from preprocessing.scalers import MinMaxScaler, RobustScaler, StandardScaler
from preprocessing.schema import BUILTIN, FieldKind, Schema, parse_schema
from preprocessing.serialization import load_pipeline, write_pipeline
from preprocessing.transforms import Log1p

__all__ = [
    "BUILTIN",
    "FieldKind",
    "Log1p",
    "MinMaxScaler",
    "NotFittedError",
    "Pipeline",
    "PreprocessingError",
    "RobustScaler",
    "Schema",
    "StandardScaler",
    "Transformer",
    "algorithms",
    "create",
    "load_pipeline",
    "parse_schema",
    "register",
    "write_pipeline",
]

#: Especificações iniciais por tipo de registro; o operador pode editá-las.
DEFAULT_SPECS: dict[str, dict] = {
    kind: {"id": f"{kind}-default", "schema": schema,
           "groups": [{"fields": fields.split(),
                       "steps": [{"algorithm": "log1p"}, {"algorithm": scaler}]}]}
    for kind, schema, scaler, fields in (
        ("flows", "traffic.flow/1", "robust",
         "bytes_total packet_count duration_seconds retransmissions"),
        ("packets", "traffic.packet/1", "standard", "length"),
        ("hosts", "traffic.host/1", "robust", "connections packets bytes"),
        ("intervals", "traffic.interval/1", "standard", "packets bytes"),
    )
}
