"""Figuras Plotly para o dashboard. Dependência opcional: nada aqui roda sem Plotly.

Importa ``plotly`` só dentro das funções, para que o resto do pacote
(``data_loader``, o exportador estático) funcione sem essa dependência.
"""

from __future__ import annotations


def _require_plotly():
    try:
        import plotly.graph_objects as go
    except ImportError as exc:
        raise RuntimeError(
            "plotly não está instalado; use experiments/dashboard/static_export.py "
            "ou instale experiments/requirements-analysis.lock") from exc
    return go


def throughput_by_workload(groups: dict[str, list[float]], title: str, y_label: str):
    go = _require_plotly()
    labels = list(groups)
    means = [sum(v) / len(v) if v else None for v in groups.values()]
    fig = go.Figure(go.Bar(x=labels, y=means))
    fig.update_layout(title=title, yaxis_title=y_label, xaxis_title="carga")
    return fig


def memory_over_time(points: list[tuple[float, float]], title: str):
    go = _require_plotly()
    x = [p[0] for p in points]
    y = [p[1] / (1024 * 1024) for p in points]
    fig = go.Figure(go.Scatter(x=x, y=y, mode="lines"))
    fig.update_layout(title=title, xaxis_title="iteração", yaxis_title="RSS (MiB)")
    return fig


def latency_distribution(values: list[float], title: str):
    go = _require_plotly()
    fig = go.Figure(go.Histogram(x=values))
    fig.update_layout(title=title, xaxis_title="segundos", yaxis_title="execuções")
    return fig


def latency_box(groups: dict[str, list[float]], title: str):
    go = _require_plotly()
    fig = go.Figure()
    for label, values in groups.items():
        fig.add_trace(go.Box(y=values, name=label))
    fig.update_layout(title=title, yaxis_title="segundos")
    return fig


def pass_fail_by_group(group_summary: list[dict]):
    go = _require_plotly()
    categories = [row["category"] for row in group_summary]
    fig = go.Figure()
    for status, color in (("n_passed", "#2ca02c"), ("n_failed", "#d62728"),
                          ("n_error", "#9467bd"), ("n_skipped", "#7f7f7f"),
                          ("n_timeout", "#ff7f0e"), ("n_not_executed", "#c7c7c7")):
        fig.add_trace(go.Bar(name=status, x=categories, y=[row[status] for row in group_summary],
                             marker_color=color))
    fig.update_layout(title="Resultado por grupo", barmode="stack", yaxis_title="casos")
    return fig


def scalability_curve(levels: list[float], values: list[float], title: str, y_label: str):
    go = _require_plotly()
    fig = go.Figure(go.Scatter(x=levels, y=values, mode="lines+markers"))
    fig.update_layout(title=title, xaxis_title="tamanho da carga", yaxis_title=y_label)
    return fig
