# Infraestrutura experimental do NEXUS

Estado: **runner, coletor, 400 casos, análise e dashboard implementados e
validados.** A campanha `func1` (os 400 casos, execução funcional) está
registrada em `experiments/results/raw/func1/`; ver
`experiments/results/reports/func1/technical_report.md` para o resultado mais
recente e `experiments/docs/FINDING_PORT_BASED_PROTOCOL_ID.md` para o único
bug de produção encontrado até agora (já corrigido e validado).

## Comandos

```
# catálogo e esquemas (só biblioteca padrão)
python3 -m experiments.build_schemas          # esquemas e dicionário de dados
python3 -m experiments.build_catalog          # valida e gera o catálogo
python3 -m experiments.build_catalog --lock   # só ao mudar casos de propósito

# executar
python3 -m experiments.runner list
python3 -m experiments.runner run --all --campaign NOME
python3 -m experiments.runner run --group THR --campaign NOME
python3 -m experiments.runner run --id THR-001 --campaign NOME
python3 -m experiments.runner run --all --campaign NOME --resume   # retoma o que falta
python3 -m experiments.runner status --campaign NOME
python3 -m experiments.runner export --campaign NOME

# validar o framework (400 casos + runner + coletor + análise + dashboard)
python3 -m unittest discover -s experiments/tests -t .
```

Esses comandos usam só a biblioteca padrão. As bibliotecas de análise e o
dashboard ficam em `experiments/.venv` e não são dependência do NEXUS:

```
uv venv experiments/.venv
uv pip install --python experiments/.venv/bin/python -r experiments/requirements-analysis.lock

# análise: gera processed/ e (com --report) reports/
python3 -m experiments.analysis.analyze --campaign NOME
python3 -m experiments.analysis.analyze --campaign NOME --group THR
python3 -m experiments.analysis.analyze --campaign NOME --report

# dashboard interativo (precisa de streamlit/plotly)
experiments/.venv/bin/streamlit run experiments/dashboard/app.py

# alternativa estática, sem nenhuma dependência opcional
python3 -m experiments.dashboard.static_export --campaign NOME --out relatorio.html
```

## Estrutura

```
experiments/
    runner.py, registry.py, collector.py, worker.py, executors.py, scenarios.py,
    faults.py, fixtures.py, live.py, live_fixture.py, plan.py, schema_validation.py
    cases/            # os 400 casos, por grupo (thr.py, mem.py, dbg.py, ...)
    schemas/           # JSON Schema de cada tipo de registro
    manifests/         # catalog.lock.json (hash de cada caso) e manifesto de cada campanha
    results/
        raw/<campanha>/<ID>/<run>/       # nunca sobrescrito
        processed/<campanha>/            # gerado por experiments.analysis.analyze
        reports/<campanha>/              # idem, com --report
    analysis/          # analisador independente (stdlib só)
    dashboard/         # dashboard independente (data_loader stdlib; app.py e
                       # visualizations.py precisam de streamlit/plotly)
    docs/              # documentação (ver lista abaixo)
    tests/             # validação do próprio framework
```

## Documentação

- `docs/PHASE0_INSPECTION.md` — inspeção do repositório antes da implementação.
- `docs/TEST_CATALOG.md` — os 400 casos, gerado, não editar à mão.
- `docs/DATA_DICTIONARY.md` — todo campo de todo esquema, gerado.
- `docs/EXPERIMENTAL_PROTOCOL.md` — objetivos, hipóteses, variáveis, metodologia.
- `docs/METRICS_REFERENCE.md` — fórmula, unidade e fronteira de cada métrica.
- `docs/REPRODUCIBILITY.md` — como outro pesquisador reproduz uma campanha.
- `docs/DASHBOARD_GUIDE.md` — como rodar e usar o dashboard.
- `docs/LIMITATIONS.md` — limitações conhecidas da infraestrutura.
- `docs/FINDING_PORT_BASED_PROTOCOL_ID.md` — achado de bug real no NEXUS, com
  reprodução e correção.

## Decisões de design

- **Aprovação:** nos casos de desempenho, aprovado significa resultado correto e
  medido. Não há limiar de velocidade inventado; comparação é papel da análise.
- **DBG:** 35 das 50 regras (ao menos uma por categoria), cada uma com controle
  negativo, mais 15 defeitos injetados. As outras 15 regras não são cobertas aqui.
- **Concorrência:** o pipeline tem uma thread de captura e uma de consumo, sem
  configuração; não há casos de concorrência.
- **Entrada CSV:** não há leitor CSV de entrada no NEXUS; só a saída CSV é testada.
- **`.venv` e `results/`** não são versionados.
- **Raw nunca é sobrescrito.** Resultados de um caso com bug de harness
  conhecido (documentado) foram revalidados numa campanha separada
  (`func1_fix_validation`), não apagando o registro original da falha.
