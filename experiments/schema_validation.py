"""Validador do subconjunto de JSON Schema usado em ``schemas/`` (biblioteca padrão).

Palavra-chave não suportada é erro: um esquema não pode parecer exigir algo que
ninguém verifica.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

SCHEMAS = Path(__file__).resolve().parent / "schemas"
_TYPES = {"object": dict, "array": list, "string": str, "boolean": bool,
          "integer": int, "number": (int, float), "null": type(None)}
_KNOWN = {"$schema", "title", "description", "type", "properties", "required",
          "additionalProperties", "items", "enum", "pattern", "minimum", "minItems",
          "maxItems", "minLength"}


def load_schema(name: str) -> dict:
    return json.loads((SCHEMAS / f"{name}.schema.json").read_text(encoding="utf-8"))


def _is(value: Any, kind: str) -> bool:
    if kind in ("integer", "number") and isinstance(value, bool):
        return False
    if kind == "number" and isinstance(value, float) and value - value != 0:
        return False  # NaN e infinito não são JSON
    return isinstance(value, _TYPES[kind])


def validate_instance(value: Any, schema: dict, path: str = "$") -> list[str]:
    if unknown := set(schema) - _KNOWN:
        raise ValueError(f"esquema usa palavras-chave não suportadas: {sorted(unknown)}")
    kinds = schema.get("type")
    if kinds is not None:
        kinds = [kinds] if isinstance(kinds, str) else kinds
        if not any(_is(value, kind) for kind in kinds):
            return [f"{path}: esperado {'/'.join(kinds)}"]
    errors: list[str] = []
    if "enum" in schema and value not in schema["enum"]:
        errors.append(f"{path}: {value!r} fora de {schema['enum']}")
    if isinstance(value, str):
        if "pattern" in schema and not re.search(schema["pattern"], value):
            errors.append(f"{path}: não corresponde a {schema['pattern']}")
        if len(value) < schema.get("minLength", 0):
            errors.append(f"{path}: texto curto demais")
    if _is(value, "number") and "minimum" in schema and value < schema["minimum"]:
        errors.append(f"{path}: menor que {schema['minimum']}")
    if isinstance(value, list):
        if not schema.get("minItems", 0) <= len(value) <= schema.get("maxItems", len(value)):
            errors.append(f"{path}: número de itens inválido")
        if "items" in schema:
            for index, item in enumerate(value):
                errors += validate_instance(item, schema["items"], f"{path}[{index}]")
    if isinstance(value, dict):
        properties = schema.get("properties", {})
        errors += [f"{path}.{key}: obrigatório" for key in schema.get("required", []) if key not in value]
        for key, item in value.items():
            if key in properties:
                errors += validate_instance(item, properties[key], f"{path}.{key}")
            elif schema.get("additionalProperties") is False:
                errors.append(f"{path}.{key}: campo não previsto")
    return errors
