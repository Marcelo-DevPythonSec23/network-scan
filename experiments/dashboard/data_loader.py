"""Carrega datasets processados para o dashboard. Só biblioteca padrão.

Não lê ``results/raw`` diretamente (isso é papel do analisador); o dashboard
só deve depender de dados já processados e versionáveis por campanha.
"""

from __future__ import annotations

import csv
import json
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROCESSED = ROOT / "results" / "processed"


@dataclass
class CampaignData:
    campaign_id: str
    test_summary: list[dict]
    group_summary: list[dict]
    distributions: list[dict]
    anomalies: list[dict]
    aggregate: dict
    manifest: dict


def list_campaigns(processed_root: Path | None = None) -> list[str]:
    processed_root = PROCESSED if processed_root is None else processed_root
    if not processed_root.is_dir():
        return []
    return sorted(p.name for p in processed_root.iterdir() if p.is_dir())


def most_complete_campaign(campaigns: list[str], processed_root: Path | None = None) -> str | None:
    """Campanha com mais execuções válidas — não é a mais recente nem a última
    em ordem alfabética; uma campanha de validação pequena (poucos casos) não
    deve virar a seleção padrão só por vir depois no alfabeto."""
    if not campaigns:
        return None
    processed_root = PROCESSED if processed_root is None else processed_root

    def runs(campaign_id: str) -> int:
        manifest = _read_json(processed_root / campaign_id / "dataset_manifest.json")
        return manifest.get("n_runs_valid", 0)

    return max(campaigns, key=runs)


def _read_csv(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    with open(path, newline="", encoding="utf-8") as handle:
        return [_coerce_row(row) for row in csv.DictReader(handle)]


def _coerce_row(row: dict) -> dict:
    """CSV só guarda texto; devolve números e ``None`` como tal, sem tocar o resto."""
    out = {}
    for key, value in row.items():
        if value == "":
            out[key] = None
            continue
        try:
            out[key] = int(value)
        except ValueError:
            try:
                out[key] = float(value)
            except ValueError:
                out[key] = value
    return out


def _read_json(path: Path) -> dict:
    if not path.is_file():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def load_campaign(campaign_id: str, processed_root: Path | None = None) -> CampaignData:
    processed_root = PROCESSED if processed_root is None else processed_root
    out_dir = processed_root / campaign_id
    return CampaignData(
        campaign_id=campaign_id,
        test_summary=_read_csv(out_dir / "test_summary.csv"),
        group_summary=_read_csv(out_dir / "group_summary.csv"),
        distributions=_read_csv(out_dir / "distributions.csv"),
        anomalies=_read_csv(out_dir / "anomalies.csv"),
        aggregate=_read_json(out_dir / "aggregate_metrics.json"),
        manifest=_read_json(out_dir / "dataset_manifest.json"),
    )


def filter_rows(rows: list[dict], **equals) -> list[dict]:
    return [row for row in rows if all(row.get(key) == value for key, value in equals.items())]


def metric_values(distributions: list[dict], test_id: str, metric: str) -> list[float]:
    return [row["value"] for row in distributions
            if row["test_id"] == test_id and row["metric"] == metric
            and isinstance(row["value"], (int, float))]


def metrics_for_test(test_summary: list[dict], test_id: str) -> list[str]:
    return sorted({row["metric"] for row in test_summary if row["test_id"] == test_id})


def category_of(test_id: str) -> str:
    return test_id.split("-")[0]
