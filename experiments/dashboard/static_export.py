"""Alternativa estática ao dashboard Streamlit: um único HTML, sem dependências opcionais.

    python3 -m experiments.dashboard.static_export --campaign CAMPAIGN_ID
    python3 -m experiments.dashboard.static_export --campaign CAMPAIGN_ID --out relatorio.html

Usa só a biblioteca padrão. Cobre a visão geral (seção A) e as tabelas de
vazão, memória, latência e escalabilidade; gráficos são barras SVG simples,
não interativos — para exploração interativa, use ``experiments/dashboard/app.py``
com Streamlit instalado.
"""

from __future__ import annotations

import argparse
import html
import sys
from pathlib import Path

from experiments.dashboard import data_loader as dl

_STATUS_COLORS = {"n_passed": "#2ca02c", "n_failed": "#d62728", "n_error": "#9467bd",
                  "n_skipped": "#7f7f7f", "n_timeout": "#ff7f0e", "n_not_executed": "#c7c7c7"}


def _escape(value) -> str:
    return html.escape(str(value)) if value is not None else ""


def _table(rows: list[dict], columns: list[str] | None = None) -> str:
    if not rows:
        return "<p><em>sem dados</em></p>"
    columns = columns or list(rows[0])
    head = "".join(f"<th>{_escape(c)}</th>" for c in columns)
    body = "".join("<tr>" + "".join(f"<td>{_escape(row.get(c))}</td>" for c in columns) + "</tr>"
                   for row in rows)
    return f'<table class="data"><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>'


def _stacked_bar_svg(group_summary: list[dict], width: int = 700, bar_height: int = 28) -> str:
    if not group_summary:
        return ""
    max_total = max(row["n_cases"] for row in group_summary) or 1
    rows_svg = []
    for index, row in enumerate(group_summary):
        y = index * (bar_height + 8)
        x = 0.0
        segments = []
        for key in ("n_passed", "n_failed", "n_error", "n_skipped", "n_timeout", "n_not_executed"):
            count = row[key]
            if not count:
                continue
            w = count / max_total * (width - 120)
            segments.append(f'<rect x="{120 + x:.1f}" y="{y}" width="{w:.1f}" '
                           f'height="{bar_height}" fill="{_STATUS_COLORS[key]}">'
                           f'<title>{key}: {count}</title></rect>')
            x += w
        label = f'<text x="0" y="{y + bar_height / 2 + 4}" font-size="13">{_escape(row["category"])}</text>'
        rows_svg.append(label + "".join(segments))
    height = len(group_summary) * (bar_height + 8)
    legend = "".join(f'<span style="color:{color}">■</span> {key[2:]} ' for key, color in
                     _STATUS_COLORS.items())
    return (f'<svg width="{width}" height="{height}">' + "".join(rows_svg) + "</svg>"
           f"<p>{legend}</p>")


def render(campaign_id: str) -> str:
    data = dl.load_campaign(campaign_id)
    agg = data.aggregate
    cards = "".join(
        f'<div class="card"><div class="n">{agg.get(key, "—")}</div><div class="l">{label}</div></div>'
        for label, key in (("Planejados", "total_cases"), ("PASSED", "passed"),
                           ("FAILED", "failed"), ("ERROR", "error"), ("SKIPPED", "skipped"),
                           ("TIMEOUT", "timeout"), ("Não executados", "not_executed")))
    completion = agg.get("completion_rate")
    completion_text = f"{completion:.1%}" if completion is not None else "indisponível"
    throughput_rows = [row for row in data.test_summary if row["metric"].startswith("throughput.")]
    memory_rows = [row for row in data.test_summary if row["metric"].startswith("memory.")]
    latency_rows = [row for row in data.test_summary if "latency" in row["metric"]
                   and row["p50"] is not None]
    anomaly_rows = data.anomalies
    return f"""<!DOCTYPE html>
<html lang="pt-BR"><head><meta charset="utf-8">
<title>NEXUS — campanha {_escape(campaign_id)}</title>
<style>
body {{ font-family: system-ui, sans-serif; margin: 2rem; color: #222; }}
.cards {{ display: flex; gap: 1rem; flex-wrap: wrap; margin-bottom: 1.5rem; }}
.card {{ border: 1px solid #ddd; border-radius: 8px; padding: 0.75rem 1rem; min-width: 110px; }}
.card .n {{ font-size: 1.6rem; font-weight: 600; }}
.card .l {{ font-size: 0.8rem; color: #666; }}
table.data {{ border-collapse: collapse; width: 100%; margin-bottom: 1.5rem; font-size: 0.85rem; }}
table.data th, table.data td {{ border: 1px solid #ddd; padding: 4px 8px; text-align: right; }}
table.data th:first-child, table.data td:first-child {{ text-align: left; }}
h2 {{ margin-top: 2rem; border-bottom: 1px solid #ddd; padding-bottom: 0.25rem; }}
</style></head><body>
<h1>Campanha <code>{_escape(campaign_id)}</code></h1>
<p>Exportação estática, sem Streamlit/Plotly. Taxa de conclusão: {completion_text}.
Casos pulados ou não executados nunca contam como aprovados.</p>
<div class="cards">{cards}</div>
<h2>Resultado por grupo</h2>
{_stacked_bar_svg(data.group_summary)}
{_table(data.group_summary)}
<h2>Vazão (throughput.*)</h2>
{_table(throughput_rows, ["test_id", "metric", "n_runs", "mean", "p90", "p99", "cv"])}
<h2>Memória (memory.*)</h2>
{_table(memory_rows, ["test_id", "metric", "n_runs", "mean", "max", "stdev"])}
<h2>Latência</h2>
{_table(latency_rows, ["test_id", "metric", "n_runs", "p50", "p90", "p95", "p99"])}
<h2>Anomalias sinalizadas (não removidas das estatísticas)</h2>
{_table(anomaly_rows)}
<h2>Proveniência</h2>
{_table([data.manifest]) if data.manifest else "<p><em>dataset_manifest.json ausente</em></p>"}
</body></html>
"""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Exportador estático do dashboard do NEXUS")
    parser.add_argument("--campaign", required=True)
    parser.add_argument("--out", default=None, help="caminho do HTML; padrão: <campanha>.html")
    args = parser.parse_args(argv)
    out_path = Path(args.out or f"{args.campaign}.html")
    out_path.write_text(render(args.campaign), encoding="utf-8")
    print(str(out_path))
    return 0


if __name__ == "__main__":
    sys.exit(main())
