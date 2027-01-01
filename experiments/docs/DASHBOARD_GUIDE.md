# Guia do dashboard

O dashboard só lê `experiments/results/processed/<campanha>/`; ele **não**
executa o NEXUS nem o runner, e não modifica nenhum arquivo. Se essa pasta
estiver vazia, rode primeiro:

```
python3 -m experiments.analysis.analyze --campaign NOME --report
```

## Interativo (Streamlit + Plotly)

Dependência opcional, instalada só em `experiments/.venv`:

```
uv venv experiments/.venv
uv pip install --python experiments/.venv/bin/python -r experiments/requirements-analysis.lock
experiments/.venv/bin/streamlit run experiments/dashboard/app.py
```

Abre em `http://localhost:8501`. Use o seletor na barra lateral para trocar
de campanha; o rádio abaixo troca de seção.

### Seções

| Seção | O que mostra |
|---|---|
| A. Visão geral | Contagem PASSED/FAILED/ERROR/SKIPPED/TIMEOUT/não executados, taxa de conclusão, gráfico empilhado por grupo, `dataset_manifest.json` bruto |
| B. Vazão | `throughput.*` por caso, top 20 por média |
| C. Memória | `memory.*` por caso; crescimento por unidade quando disponível |
| D. Diagnóstico | Latência de diagnóstico automático (não é tempo humano) e cobertura de regras/defeitos do grupo DBG |
| E. Tráfego ao vivo | Métricas `live.*` do grupo LIV |
| F. Latência | Box plot comparando `time.wall_seconds` entre casos escolhidos, mais a tabela de percentis |
| G. Escalabilidade | Métricas por caso do grupo SCA — confira `docs/TEST_CATALOG.md` para o nível de carga de cada ID antes de ler como curva |
| H. Preprocessing | Métricas do grupo PRE, incluindo validação numérica contra NumPy/scikit-learn quando existir |
| I. Explorador bruto | Digite um ID de caso para ver suas métricas, um histograma da distribuição de uma métrica escolhida, anomalias sinalizadas e o caminho dos dados brutos |
| J. Comparação de ambientes | `dataset_manifest.json` de várias campanhas lado a lado — nenhuma medida é combinada automaticamente |

Nunca classifica caso pulado ou não executado como aprovado — isso é
verificado em `experiments/tests/test_dashboard.py` e
`experiments/tests/test_analysis.py`.

## Alternativa estática (sem dependência opcional)

```
python3 -m experiments.dashboard.static_export --campaign NOME --out relatorio.html
```

Gera um único arquivo HTML autocontido (barras SVG simples, tabelas), sem
Streamlit, Plotly nem conexão com servidor algum — abre direto no navegador.
Cobre a visão geral, vazão, memória, latência e anomalias; não tem os
filtros interativos da versão Streamlit.

## Exportação tabular

Os mesmos dados que alimentam o dashboard já são CSV/JSON comuns em
`experiments/results/processed/<campanha>/`:

- `test_summary.csv` — uma linha por (caso, métrica).
- `group_summary.csv` — uma linha por grupo (THR, MEM, ...).
- `distributions.csv` — uma linha por (execução, métrica); para histograma
  ou análise externa.
- `anomalies.csv` — pontos sinalizados pela regra de 1.5×IQR.
- `aggregate_metrics.json` — contagens e taxa de aprovação globais.

Qualquer ferramenta de planilha ou `pandas.read_csv` funciona sem o
dashboard.
