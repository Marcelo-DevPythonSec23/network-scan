"""Analisador independente dos resultados experimentais do NEXUS.

    python3 -m experiments.analysis.analyze --campaign CAMPAIGN_ID
    python3 -m experiments.analysis.analyze --campaign CAMPAIGN_ID --group THR
    python3 -m experiments.analysis.analyze --campaign CAMPAIGN_ID --export csv
    python3 -m experiments.analysis.analyze --campaign CAMPAIGN_ID --report

Não importa ``experiments.runner`` nem qualquer módulo de produção do NEXUS;
só lê ``results/raw`` e escreve em ``results/processed`` e ``results/reports``.
Nunca modifica os registros brutos.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from experiments.analysis import ANALYSIS_VERSION
from experiments.analysis.statistics import iqr as calc_iqr
from experiments.analysis.statistics import median as calc_median
from experiments.analysis.statistics import summarize
from experiments.analysis.validation import LoadReport, load_campaign, numeric_metric_values
from experiments.registry import load_cases

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results"
SEED = 20261231  # mesma semente operacional do catálogo; só para o bootstrap


def _write_csv(path: Path, fieldnames: list[str], rows: list[dict]) -> None:
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def build_test_summary(report: LoadReport) -> list[dict]:
    by_test: dict[str, list] = defaultdict(list)
    for run in report.runs:
        by_test[run.test_id].append(run)
    rows = []
    for test_id, runs in sorted(by_test.items()):
        metrics = sorted({key for run in runs for key in run.result["metrics"]})
        for metric in metrics:
            values, run_ids, missing = numeric_metric_values(runs, metric)
            stats = summarize(values, seed=SEED)
            rows.append({
                "campaign_id": runs[0].campaign_id, "test_id": test_id, "metric": metric,
                "unit": "", "n_runs": len(values), "n_missing": missing, **stats,
                "source_run_ids": " ".join(run_ids),
            })
    return rows


def _case_outcome(statuses: list[str]) -> str:
    """Pior desfecho entre repetições; prioridade fixa para não confundir com "passou"."""
    priority = ("ERROR", "FAILED", "TIMEOUT", "SKIPPED", "CANCELLED", "PASSED")
    for status in priority:
        if status in statuses:
            return status
    return "NOT_EXECUTED"


def build_group_summary(report: LoadReport, campaign_id: str) -> list[dict]:
    cases = load_cases()
    by_category: dict[str, list[str]] = defaultdict(list)
    for case in cases:
        by_category[case["category"]].append(case["id"])
    statuses_by_test: dict[str, list[str]] = defaultdict(list)
    for run in report.runs:
        statuses_by_test[run.test_id].append(run.result["status"])
    rows = []
    for category in sorted(by_category):
        ids = by_category[category]
        outcomes = [_case_outcome(statuses_by_test.get(test_id, [])) for test_id in ids]
        counts = {status: outcomes.count(status) for status in
                  ("PASSED", "FAILED", "ERROR", "SKIPPED", "TIMEOUT", "NOT_EXECUTED")}
        n_cases = len(ids)
        rows.append({
            "campaign_id": campaign_id, "category": category, "n_cases": n_cases,
            "n_passed": counts["PASSED"], "n_failed": counts["FAILED"],
            "n_error": counts["ERROR"], "n_skipped": counts["SKIPPED"],
            "n_timeout": counts["TIMEOUT"], "n_not_executed": counts["NOT_EXECUTED"],
            "pass_rate": counts["PASSED"] / n_cases if n_cases else None,
        })
    return rows


def build_distributions(report: LoadReport) -> list[dict]:
    rows = []
    for run in report.runs:
        for metric, value in run.result["metrics"].items():
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                continue
            if isinstance(value, float) and value != value:
                continue
            rows.append({"campaign_id": run.campaign_id, "test_id": run.test_id,
                        "run_id": run.run_id, "metric": metric, "value": value})
    return rows


def build_anomalies(report: LoadReport, threshold: float = 1.5) -> list[dict]:
    """Regra de Tukey (1.5x IQR); sinaliza, não remove nem recalcula estatísticas sem o ponto."""
    by_test: dict[str, list] = defaultdict(list)
    for run in report.runs:
        by_test[run.test_id].append(run)
    rows = []
    for test_id, runs in sorted(by_test.items()):
        metrics = sorted({key for run in runs for key in run.result["metrics"]})
        for metric in metrics:
            values, run_ids, _ = numeric_metric_values(runs, metric)
            if len(values) < 4:
                continue
            med, spread = calc_median(values), calc_iqr(values)
            for value, run_id in zip(values, run_ids):
                deviation = 0.0 if spread == 0 else abs(value - med) / spread
                if spread > 0 and deviation > threshold:
                    rows.append({
                        "campaign_id": runs[0].campaign_id, "test_id": test_id, "metric": metric,
                        "run_id": run_id, "value": value, "median": med, "iqr": spread,
                        "deviation_iqr": deviation, "rule": "1.5x_iqr"})
    return rows


def build_aggregate_metrics(group_summary: list[dict], campaign_id: str) -> dict:
    totals = {key: sum(row[key] for row in group_summary) for key in
             ("n_cases", "n_passed", "n_failed", "n_error", "n_skipped", "n_timeout",
              "n_not_executed")}
    return {
        "campaign_id": campaign_id, "total_cases": totals["n_cases"],
        "passed": totals["n_passed"], "failed": totals["n_failed"], "error": totals["n_error"],
        "skipped": totals["n_skipped"], "timeout": totals["n_timeout"],
        "not_executed": totals["n_not_executed"],
        "overall_pass_rate": totals["n_passed"] / totals["n_cases"] if totals["n_cases"] else None,
        "completion_rate": (totals["n_cases"] - totals["n_not_executed"]) / totals["n_cases"]
        if totals["n_cases"] else None,
        "by_group": {row["category"]: {k: row[k] for k in row if k != "campaign_id"}
                    for row in group_summary},
    }


def process_campaign(campaign_id: str, *, group: str | None = None) -> dict:
    report = load_campaign(RESULTS / "raw", campaign_id, group=group)
    test_summary = build_test_summary(report)
    group_summary = build_group_summary(report, campaign_id)
    distributions = build_distributions(report)
    anomalies = build_anomalies(report)
    aggregate = build_aggregate_metrics(group_summary, campaign_id)

    out_dir = RESULTS / "processed" / campaign_id
    out_dir.mkdir(parents=True, exist_ok=True)
    outputs = []
    if test_summary:
        _write_csv(out_dir / "test_summary.csv", list(test_summary[0]), test_summary)
        outputs.append("test_summary.csv")
    if group_summary:
        _write_csv(out_dir / "group_summary.csv", list(group_summary[0]), group_summary)
        outputs.append("group_summary.csv")
    if distributions:
        _write_csv(out_dir / "distributions.csv", list(distributions[0]), distributions)
        outputs.append("distributions.csv")
    anomaly_fields = ["campaign_id", "test_id", "metric", "run_id", "value", "median", "iqr",
                      "deviation_iqr", "rule"]
    _write_csv(out_dir / "anomalies.csv", anomaly_fields, anomalies)
    outputs.append("anomalies.csv")
    (out_dir / "aggregate_metrics.json").write_text(
        json.dumps(aggregate, ensure_ascii=False, indent=2), encoding="utf-8")
    outputs.append("aggregate_metrics.json")

    manifest = {
        "campaign_id": campaign_id, "generated_utc": datetime.now(timezone.utc).isoformat(),
        "analyzer_version": ANALYSIS_VERSION, "source_raw_path": str(RESULTS / "raw" / campaign_id),
        "n_runs_total": report.n_total, "n_runs_valid": report.n_valid,
        "n_runs_invalid": report.n_invalid, "validation_errors": report.errors[:50],
        "outputs": outputs,
    }
    (out_dir / "dataset_manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    return {"report": report, "aggregate": aggregate, "manifest": manifest, "out_dir": out_dir}


def write_reports(campaign_id: str, result: dict) -> None:
    out_dir = RESULTS / "reports" / campaign_id
    out_dir.mkdir(parents=True, exist_ok=True)
    aggregate = result["aggregate"]
    manifest = result["manifest"]
    lines = [
        f"# Relatório técnico — campanha `{campaign_id}`", "",
        f"Gerado em {manifest['generated_utc']} por experiments.analysis {manifest['analyzer_version']}.",
        "", "## Execução", "",
        f"- Casos planejados: {aggregate['total_cases']}",
        f"- PASSED: {aggregate['passed']}", f"- FAILED: {aggregate['failed']}",
        f"- ERROR: {aggregate['error']}", f"- SKIPPED: {aggregate['skipped']}",
        f"- TIMEOUT: {aggregate['timeout']}", f"- NÃO EXECUTADOS: {aggregate['not_executed']}",
        f"- Taxa de conclusão: {aggregate['completion_rate']:.1%}"
        if aggregate['completion_rate'] is not None else "- Taxa de conclusão: indisponível",
        f"- Taxa de aprovação (sobre o total planejado): {aggregate['overall_pass_rate']:.1%}"
        if aggregate['overall_pass_rate'] is not None else "- Taxa de aprovação: indisponível",
        "", "## Por grupo", "", "| Grupo | Casos | PASSED | FAILED | ERROR | SKIPPED | TIMEOUT | Não exec. |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for category, row in sorted(aggregate["by_group"].items()):
        lines.append(f"| {category} | {row['n_cases']} | {row['n_passed']} | {row['n_failed']} | "
                    f"{row['n_error']} | {row['n_skipped']} | {row['n_timeout']} | "
                    f"{row['n_not_executed']} |")
    lines += ["", "## Validação dos dados brutos", "",
             f"- Execuções lidas: {manifest['n_runs_total']}",
             f"- Válidas contra o esquema: {manifest['n_runs_valid']}",
             f"- Rejeitadas: {manifest['n_runs_invalid']}"]
    if manifest["validation_errors"]:
        lines += ["", "Primeiros erros:", ""] + [f"- {error}" for error in
                                                 manifest["validation_errors"][:20]]
    (out_dir / "technical_report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    stat_lines = [
        f"# Relatório estatístico — campanha `{campaign_id}`", "",
        "Cada linha de `test_summary.csv` resume uma métrica de um caso ao longo das "
        "execuções medidas daquela campanha. `n_runs` é quantas execuções tinham a "
        "métrica disponível; `n_missing` quantas não tinham (não é erro — várias "
        "métricas só existem para certas categorias de caso).", "",
        "IC 95% da mediana usa bootstrap não-paramétrico sobre as execuções "
        "(≥ 3 execuções; menos que isso, `null`). Ver "
        "`experiments/docs/METRICS_REFERENCE.md` para as fórmulas.", "",
        f"Total de linhas de métrica processadas: {len(result.get('test_summary', []))}.",
    ]
    (out_dir / "statistical_report.md").write_text("\n".join(stat_lines) + "\n", encoding="utf-8")

    limitations = [
        f"# Limitações — campanha `{campaign_id}`", "",
        "- Estatísticas são descritivas; nenhum teste de significância formal é "
        "calculado aqui (ver `experiments/analysis/comparisons.py` para o que existe: "
        "diferença de mediana e delta de Cliff, não p-valores).",
        "- IC de bootstrap usa `experiments.analysis.statistics.SEED` fixo — "
        "reprodutível entre execuções do analisador, não uma nova amostragem aleatória "
        "a cada chamada.",
        "- `anomalies.csv` sinaliza pontos a mais de 1.5×IQR da mediana; nenhum ponto "
        "é removido das estatísticas agregadas.",
        "- Medidas de CPU/memória refletem uma máquina de desenvolvimento, não "
        "necessariamente ociosa (ver `load_average` em cada `metadata.json`).",
    ]
    (out_dir / "limitations.md").write_text("\n".join(limitations) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Analisador experimental do NEXUS")
    parser.add_argument("--campaign", required=True)
    parser.add_argument("--group", choices=["THR", "MEM", "DBG", "LIV", "LAT", "SCA", "ROB", "PRE"])
    parser.add_argument("--export", choices=["csv"], help="já exportado por padrão; mantido por clareza de CLI")
    parser.add_argument("--report", action="store_true")
    args = parser.parse_args(argv)

    result = process_campaign(args.campaign, group=args.group)
    result["test_summary"] = build_test_summary(result["report"])
    print(json.dumps({
        "campaign_id": args.campaign, "out_dir": str(result["out_dir"]),
        "n_runs_valid": result["manifest"]["n_runs_valid"],
        "n_runs_invalid": result["manifest"]["n_runs_invalid"],
        "outputs": result["manifest"]["outputs"],
    }, ensure_ascii=False))
    if args.report:
        write_reports(args.campaign, result)
        print(json.dumps({"reports": str(RESULTS / "reports" / args.campaign)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
