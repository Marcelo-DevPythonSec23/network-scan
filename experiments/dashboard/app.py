"""Dashboard Streamlit dos resultados processados do NEXUS.

    experiments/.venv/bin/streamlit run experiments/dashboard/app.py

Só lê ``experiments/results/processed``; não executa o NEXUS, não depende da
sua CLI, não modifica nenhum registro. Se ``experiments/results/processed``
estiver vazio, rode primeiro ``python3 -m experiments.analysis.analyze
--campaign <id>``.
"""

from __future__ import annotations

import sys
from pathlib import Path

# `streamlit run` executes este arquivo como script solto e só põe
# experiments/dashboard/ no sys.path, não a raiz do repositório — sem isto,
# o import absoluto abaixo falha com ModuleNotFoundError: No module named
# 'experiments'.
_REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

import streamlit as st

from experiments.dashboard import data_loader as dl
from experiments.dashboard import visualizations as viz

st.set_page_config(page_title="NEXUS — campanha experimental", layout="wide")

campaigns = dl.list_campaigns()
if not campaigns:
    st.error("Nenhuma campanha processada em experiments/results/processed. "
            "Rode `python3 -m experiments.analysis.analyze --campaign <id>` primeiro.")
    st.stop()

with st.sidebar:
    default_campaign = dl.most_complete_campaign(campaigns)
    campaign_id = st.selectbox("Campanha", campaigns, index=campaigns.index(default_campaign))
    data = dl.load_campaign(campaign_id)
    section = st.radio("Seção", [
        "A. Visão geral", "B. Vazão", "C. Memória", "D. Diagnóstico", "E. Tráfego ao vivo",
        "F. Latência", "G. Escalabilidade", "H. Preprocessing", "I. Explorador bruto",
        "J. Comparação de ambientes",
    ])

# -- A. Visão geral ------------------------------------------------------------------

if section == "A. Visão geral":
    st.title(f"Campanha `{campaign_id}`")
    agg = data.aggregate
    if not agg:
        st.warning("aggregate_metrics.json não encontrado para esta campanha.")
    else:
        cols = st.columns(7)
        labels = [("Planejados", "total_cases"), ("PASSED", "passed"), ("FAILED", "failed"),
                  ("ERROR", "error"), ("SKIPPED", "skipped"), ("TIMEOUT", "timeout"),
                  ("Não executados", "not_executed")]
        for col, (label, key) in zip(cols, labels):
            col.metric(label, agg.get(key, "—"))
        if agg.get("completion_rate") is not None:
            st.progress(agg["completion_rate"], text=f"{agg['completion_rate']:.1%} concluído")
        st.caption("Casos pulados ou não executados nunca contam como aprovados.")
        st.plotly_chart(viz.pass_fail_by_group(data.group_summary), width="stretch")
    manifest = data.manifest
    if manifest:
        st.subheader("Proveniência dos dados")
        st.json(manifest)

# -- B. Vazão -------------------------------------------------------------------------

elif section == "B. Vazão":
    st.title("Vazão")
    throughput_metrics = sorted({row["metric"] for row in data.test_summary
                                 if row["metric"].startswith("throughput.")})
    if not throughput_metrics:
        st.info("Nenhuma métrica de throughput.* nos dados processados desta campanha.")
    metric = st.selectbox("Métrica", throughput_metrics) if throughput_metrics else None
    if metric:
        rows = [row for row in data.test_summary if row["metric"] == metric and row["mean"] is not None]
        rows.sort(key=lambda r: r["mean"] or 0, reverse=True)
        groups = {row["test_id"]: [row["mean"]] for row in rows[:20]}
        st.plotly_chart(viz.throughput_by_workload(groups, f"{metric} por caso (top 20)", metric),
                        width="stretch")
        st.dataframe(rows, width="stretch")

# -- C. Memória -----------------------------------------------------------------------

elif section == "C. Memória":
    st.title("Memória")
    mem_rows = [row for row in data.test_summary if row["metric"].startswith("memory.")]
    metrics = sorted({row["metric"] for row in mem_rows})
    metric = st.selectbox("Métrica", metrics) if metrics else None
    if metric:
        rows = [row for row in mem_rows if row["metric"] == metric]
        st.dataframe(rows, width="stretch")
        growth_rows = [row for row in data.test_summary
                      if row["metric"] == "memory.growth_bytes_per_unit" and row["mean"] is not None]
        if growth_rows:
            st.subheader("Crescimento de memória por unidade (bytes)")
            st.dataframe(growth_rows, width="stretch")

# -- D. Diagnóstico ---------------------------------------------------------------------

elif section == "D. Diagnóstico":
    st.title("Diagnóstico e depuração")
    dbg_rows = [row for row in data.test_summary if row["test_id"].startswith("DBG-")]
    latency_rows = [row for row in dbg_rows if row["metric"] == "diagnostic.latency_seconds"]
    if latency_rows:
        st.subheader("Latência de diagnóstico automático (não é tempo humano de depuração)")
        st.dataframe(latency_rows, width="stretch")
    dbg_group = dl.filter_rows(data.group_summary, category="DBG")
    if dbg_group:
        row = dbg_group[0]
        st.metric("Casos de regra/defeito com todas as execuções PASSED",
                  f"{row['n_passed']}/{row['n_cases']}")
    st.caption("Detecção correta, falso positivo/negativo e evidência completa vêm dos "
              "critérios de aceitação de cada caso DBG-*, não são recalculados aqui.")

# -- E. Tráfego ao vivo -----------------------------------------------------------------

elif section == "E. Tráfego ao vivo":
    st.title("Tráfego ao vivo")
    liv_rows = [row for row in data.test_summary if row["test_id"].startswith("LIV-")]
    live_metrics = sorted({row["metric"] for row in liv_rows if row["metric"].startswith("live.")})
    metric = st.selectbox("Métrica", live_metrics) if live_metrics else None
    if metric:
        st.dataframe([row for row in liv_rows if row["metric"] == metric], width="stretch")
    else:
        st.info("Nenhuma métrica live.* processada para esta campanha.")

# -- F. Latência ------------------------------------------------------------------------

elif section == "F. Latência":
    st.title("Latência")
    lat_rows = [row for row in data.test_summary if "latency" in row["metric"]
               and row["p50"] is not None]
    test_ids = sorted({row["test_id"] for row in lat_rows})
    chosen = st.multiselect("Casos", test_ids, default=test_ids[:5])
    if chosen:
        groups = {test_id: dl.metric_values(data.distributions, test_id, "time.wall_seconds")
                  for test_id in chosen}
        groups = {k: v for k, v in groups.items() if v}
        if groups:
            st.plotly_chart(viz.latency_box(groups, "Distribuição de tempo de parede"),
                            width="stretch")
        st.dataframe([row for row in lat_rows if row["test_id"] in chosen],
                    width="stretch")

# -- G. Escalabilidade --------------------------------------------------------------------

elif section == "G. Escalabilidade":
    st.title("Escalabilidade")
    sca_rows = [row for row in data.test_summary if row["test_id"].startswith("SCA-")]
    metrics = sorted({row["metric"] for row in sca_rows if row["mean"] is not None})
    metric = st.selectbox("Métrica", metrics) if metrics else None
    if metric:
        rows = sorted((row for row in sca_rows if row["metric"] == metric),
                      key=lambda r: r["test_id"])
        st.dataframe(rows, width="stretch")
        st.caption("Ordem por ID do caso, não por tamanho de carga real — confira "
                  "TEST_CATALOG.md para o nível de cada ID antes de ler como curva.")

# -- H. Preprocessing ---------------------------------------------------------------------

elif section == "H. Preprocessing":
    st.title("Preprocessing")
    pre_rows = [row for row in data.test_summary if row["test_id"].startswith("PRE-")]
    metrics = sorted({row["metric"] for row in pre_rows})
    metric = st.selectbox("Métrica", metrics) if metrics else None
    if metric:
        st.dataframe([row for row in pre_rows if row["metric"] == metric],
                    width="stretch")
    ref_rows = [row for row in pre_rows if row["metric"] == "output.matches_reference"]
    if ref_rows:
        st.subheader("Validação numérica contra NumPy/scikit-learn")
        st.dataframe(ref_rows, width="stretch")

# -- I. Explorador bruto --------------------------------------------------------------------

elif section == "I. Explorador bruto":
    st.title("Explorador de execuções")
    test_id = st.text_input("ID do caso (ex.: THR-001)")
    if test_id:
        rows = [row for row in data.test_summary if row["test_id"] == test_id.upper()]
        if not rows:
            st.warning("Nenhum dado processado para esse ID nesta campanha.")
        else:
            st.dataframe(rows, width="stretch")
            metric = st.selectbox("Métrica para ver amostras brutas",
                                  dl.metrics_for_test(data.test_summary, test_id.upper()))
            values = dl.metric_values(data.distributions, test_id.upper(), metric)
            if values:
                st.plotly_chart(viz.latency_distribution(values, f"{test_id.upper()} — {metric}"),
                                width="stretch")
            anomalies = dl.filter_rows(data.anomalies, test_id=test_id.upper())
            if anomalies:
                st.subheader("Anomalias sinalizadas (não removidas das estatísticas)")
                st.dataframe(anomalies, width="stretch")
            run_dir = dl.ROOT / "results" / "raw" / campaign_id / test_id.upper()
            st.caption(f"Dados brutos em `{run_dir}`.")

# -- J. Comparação de ambientes ------------------------------------------------------------

elif section == "J. Comparação de ambientes":
    st.title("Comparação entre ambientes")
    st.write("Cada campanha carrega seu próprio `dataset_manifest.json` com SO, Python, CPU, "
            "git e dependências — confira antes de comparar números entre campanhas.")
    chosen = st.multiselect("Campanhas", campaigns, default=[campaign_id])
    for other_id in chosen:
        other = dl.load_campaign(other_id)
        st.subheader(other_id)
        st.json(other.manifest)
    st.caption("Nenhuma medida é combinada automaticamente entre campanhas diferentes.")
