"""Carrega e valida o catálogo de casos."""

from __future__ import annotations

import hashlib
import importlib
import json
from collections import Counter
from pathlib import Path

from experiments.vocabulary import (
    CAPABILITIES, FAILURE_CLASSES, FIXTURES, METRICS, OPERATIONS, OPERATORS,
)

CATEGORIES = ("THR", "MEM", "DBG", "LIV", "LAT", "SCA", "ROB", "PRE")
PER_CATEGORY = 50
ROOT = Path(__file__).resolve().parent
LOCK = ROOT / "manifests" / "catalog.lock.json"


def load_cases() -> list[dict]:
    cases: list[dict] = []
    for name in CATEGORIES:
        cases += importlib.import_module(f"experiments.cases.{name.lower()}").CASES
    return cases


def case_hash(case: dict) -> str:
    text = json.dumps(case, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(text.encode()).hexdigest()


def identity(case: dict) -> str:
    """(operação, condição, asserção): dois casos não podem coincidir nas três."""
    return json.dumps([case["operation"], case["input"], case["independent"], case["acceptance"]],
                      sort_keys=True, ensure_ascii=False)


def validate(cases: list[dict]) -> list[str]:
    """Problemas encontrados; lista vazia significa catálogo válido."""
    from experiments.schema_validation import load_schema, validate_instance

    problems: list[str] = []
    schema = load_schema("case")
    ids = Counter(case["id"] for case in cases)
    problems += [f"ID duplicado: {key}" for key, count in ids.items() if count > 1]
    counts = Counter(case["category"] for case in cases)
    for name in CATEGORIES:
        if counts[name] != PER_CATEGORY:
            problems.append(f"{name}: {counts[name]} casos (esperados {PER_CATEGORY})")
        expected = {f"{name}-{n:03d}" for n in range(1, PER_CATEGORY + 1)}
        if missing := expected - set(ids):
            problems.append(f"{name}: IDs ausentes {sorted(missing)[:5]}")
    seen: dict[str, str] = {}
    for case in cases:
        where = case["id"]
        problems += [f"{where}: {item}" for item in validate_instance(case, schema)]
        if (other := seen.setdefault(identity(case), where)) != where:
            problems.append(f"{where}: mesma operação, condição e asserção de {other}")
        if case["operation"] not in OPERATIONS:
            problems.append(f"{where}: operação desconhecida {case['operation']}")
        fixture = FIXTURES.get(case["input"]["fixture"])
        if fixture is None:
            problems.append(f"{where}: gerador desconhecido {case['input']['fixture']}")
            continue
        if set(case["input"]["params"]) != fixture.params:
            problems.append(f"{where}: parâmetros {sorted(case['input']['params'])} "
                            f"diferem de {sorted(fixture.params)}")
        for metric, operator, value in case["acceptance"]:
            if metric not in METRICS:
                problems.append(f"{where}: métrica desconhecida {metric}")
            if operator not in OPERATORS:
                problems.append(f"{where}: operador desconhecido {operator}")
            if isinstance(value, str) and value.startswith("fixture."):
                if value.removeprefix("fixture.") not in fixture.truth:
                    problems.append(f"{where}: gabarito {value} não é fornecido pelo gerador")
        problems += [f"{where}: métrica desconhecida {m}" for m in case["measurements"] if m not in METRICS]
        problems += [f"{where}: capacidade desconhecida {r}" for r in case["requires"] if r not in CAPABILITIES]
        problems += [f"{where}: classe de falha desconhecida {f}"
                     for f in case["failure_classes"] if f not in FAILURE_CLASSES]
    return problems


def unresolved_targets() -> list[str]:
    missing = []
    for name, operation in OPERATIONS.items():
        for target in operation.targets:
            module, _, attribute = target.partition(":")
            try:
                getattr(importlib.import_module(module), attribute)
            except (ImportError, AttributeError) as exc:
                missing.append(f"{name}: {target} ({exc})")
    return missing


def lock_differences(cases: list[dict]) -> list[str]:
    locked = json.loads(LOCK.read_text(encoding="utf-8"))
    current = {case["id"]: case_hash(case) for case in cases}
    return sorted(key for key in locked.keys() | current.keys() if locked.get(key) != current.get(key))
