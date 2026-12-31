"""Leitura e escrita de especificações e parâmetros, somente em JSON.

Nada é desserializado como objeto ou código: o conteúdo é validado por
``Pipeline`` e os algoritmos vêm do registro.
"""

from __future__ import annotations

import json
import math
from typing import Any, BinaryIO

from preprocessing.errors import PreprocessingError
from preprocessing.pipeline import Pipeline

MAX_DOCUMENT_BYTES = 4 * 1024 * 1024


def _no_constant(name: str) -> None:
    raise PreprocessingError(f"JSON: {name} não é permitido")


def _number(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        raise PreprocessingError("JSON: número fora do alcance de float")
    return value


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise PreprocessingError(f"JSON: chave repetida {key!r}")
        result[key] = value
    return result


def strict_loads(text: str | bytes, *, allow_non_finite: bool = False) -> Any:
    """JSON sem chaves repetidas; por padrão também sem NaN e infinito."""
    options: dict[str, Any] = {"object_pairs_hook": _unique}
    if not allow_non_finite:
        options.update(parse_constant=_no_constant, parse_float=_number)
    try:
        return json.loads(text, **options)
    except PreprocessingError:
        raise
    except RecursionError:
        raise PreprocessingError("JSON: aninhamento profundo demais") from None
    except ValueError as exc:
        raise PreprocessingError(f"JSON inválido: {exc}") from None


def load_document(path: str) -> Any:
    try:
        with open(path, "rb") as handle:
            data = handle.read(MAX_DOCUMENT_BYTES + 1)
    except OSError as exc:
        raise PreprocessingError(f"não foi possível ler {path}: {exc}") from None
    if len(data) > MAX_DOCUMENT_BYTES:
        raise PreprocessingError(f"{path}: maior que {MAX_DOCUMENT_BYTES} bytes")
    return strict_loads(data)


def load_pipeline(path: str) -> Pipeline:
    return Pipeline.from_dict(load_document(path))


def pipeline_json(pipeline: Pipeline) -> str:
    return json.dumps(pipeline.to_dict(), ensure_ascii=False, indent=2, allow_nan=False)


def write_pipeline(pipeline: Pipeline, stream: BinaryIO) -> None:
    stream.write(pipeline_json(pipeline).encode() + b"\n")
