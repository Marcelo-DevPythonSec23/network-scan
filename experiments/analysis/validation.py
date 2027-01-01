"""Carrega e valida os dados brutos de uma campanha antes de qualquer agregação.

Nunca modifica os arquivos em ``results/raw``; só lê e classifica.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from experiments.schema_validation import load_schema, validate_instance

RESULT_SCHEMA = load_schema("result")
METADATA_SCHEMA = load_schema("run_metadata")


@dataclass
class RawRun:
    """Um par ``result.json``/``metadata.json`` já validado."""

    campaign_id: str
    test_id: str
    run_id: str
    path: Path
    result: dict
    metadata: dict


@dataclass
class LoadReport:
    runs: list[RawRun] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    n_total: int = 0

    @property
    def n_valid(self) -> int:
        return len(self.runs)

    @property
    def n_invalid(self) -> int:
        return self.n_total - self.n_valid


def _read_json(path: Path) -> dict | None:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return None if isinstance(exc, OSError) else {"__error__": str(exc)}


def load_campaign(raw_root: Path, campaign_id: str, *, group: str | None = None) -> LoadReport:
    """Varre ``raw_root/campaign_id/*/*/`` e valida cada execução contra o esquema.

    ``group`` filtra por prefixo de categoria (p.ex. ``THR``), sem reprocessar
    o resto.
    """
    campaign_dir = raw_root / campaign_id
    report = LoadReport()
    if not campaign_dir.is_dir():
        report.errors.append(f"campanha não encontrada: {campaign_dir}")
        return report
    for test_dir in sorted(campaign_dir.iterdir()):
        if not test_dir.is_dir():
            continue
        if group and not test_dir.name.startswith(f"{group}-"):
            continue
        for run_dir in sorted(test_dir.iterdir()):
            result_path = run_dir / "result.json"
            metadata_path = run_dir / "metadata.json"
            if not result_path.is_file():
                continue
            report.n_total += 1
            result = _read_json(result_path)
            metadata = _read_json(metadata_path)
            if result is None:
                report.errors.append(f"{result_path}: ilegível ou JSON inválido")
                continue
            if metadata is None:
                report.errors.append(f"{metadata_path}: ilegível ou JSON inválido")
                continue
            result_problems = validate_instance(result, RESULT_SCHEMA)
            metadata_problems = validate_instance(metadata, METADATA_SCHEMA)
            problems = result_problems + metadata_problems
            if problems:
                report.errors.append(f"{run_dir}: {'; '.join(problems)}")
                continue
            if result["test_id"] != test_dir.name:
                report.errors.append(
                    f"{run_dir}: test_id do result.json ({result['test_id']}) "
                    f"não bate com a pasta ({test_dir.name})")
                continue
            report.runs.append(RawRun(
                campaign_id=result["campaign_id"], test_id=result["test_id"],
                run_id=result["run_id"], path=run_dir, result=result, metadata=metadata))
    return report


def numeric_metric_values(runs: list[RawRun], metric: str) -> tuple[list[float], list[str], int]:
    """(valores numéricos, run_ids de origem, nº de runs sem a métrica ou não numéricas)."""
    values, run_ids, missing = [], [], 0
    for run in runs:
        value = run.result["metrics"].get(metric)
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            missing += 1
            continue
        if isinstance(value, float) and value != value:  # NaN
            missing += 1
            continue
        values.append(float(value))
        run_ids.append(run.run_id)
    return values, run_ids, missing
