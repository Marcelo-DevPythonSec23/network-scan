# Relatório — Preprocessing Engine (017)

Data: 2026-12-31. Branch: `feature/preprocessing-engine`, criada a partir de
`evolution/traffic-analysis-platform-v3` (`cadc531`). O documento de requisitos
chama o projeto de NEXUS; no repositório ele é o Network Scanner.

## 1. Diagnóstico da arquitetura encontrada

- Projeto Python >= 3.10, sem dependência de runtime; CLI `argparse` com
  handlers em `CLI/commands`.
- `traffic/` já fornece leitura incremental (`CaptureReader`), análise
  (`analyze_capture`), fluxos (`FlowStats`), agregação por host
  (`aggregate_flows`) e por janela (`build_timeline`).
- Configuração em JSON com validação estrita (`traffic/config.py`) e CSV
  protegido (`reporting/csv_safe.py`), convenções reaproveitadas.
- Linha de base: 684 testes, Ruff e mypy sem erros.
- Não existia normalização nem escalonamento.

## 2. Arquitetura implementada

Pacote novo `preprocessing/`, que importa `traffic` e não é importado por ele.
Registros → schema → pipeline por campo → JSON. Diagrama em
[`PREPROCESSING.md`](../PREPROCESSING.md).

## 3. Arquivos criados

- `preprocessing/`: `__init__`, `base`, `errors`, `pipeline`, `records`,
  `scalers`, `schema`, `serialization`, `statistics`, `transforms`, `validation`.
- `CLI/commands/preprocess.py`.
- `benchmarks/preprocessing_benchmark.py`.
- `tests/unit/test_preprocessing_math.py`,
  `tests/unit/test_preprocessing_pipeline.py`,
  `tests/integration/test_preprocessing_traffic.py`,
  `tests/tools/preprocessing_scenarios.py`.
- `docs/PREPROCESSING.md`, este relatório e
  `docs/benchmarks/preprocessing_{baseline.md,baseline.json,distributions.md}`.

## 4. Arquivos modificados

- `CLI/parser.py`: subcomando `traffic preprocess`.
- `CLI/commands/traffic.py`: registro do handler.
- `pyproject.toml`: `preprocessing` no mypy.
- `README.md`: seção curta.

A mudança no CI (compilar `preprocessing` e rodar o benchmark curto) **não foi
publicada**: o token usado no push não tem o escopo `workflow`. Está em
[`preprocessing_ci.patch`](preprocessing_ci.patch); aplique com
`git apply docs/evolution/preprocessing_ci.patch`.

Nenhum motor de captura, dissecação, remontagem ou análise foi alterado.

## 5. e 6. Algoritmos e fundamentação

`log1p`, `standard` (Welford, `ddof=0` por padrão), `robust` (quantis tipo 7) e
`minmax` (intervalo configurável; `keep`, `clip`, `error`). Fórmulas, domínios e
casos degenerados em [`PREPROCESSING.md`](../PREPROCESSING.md#3-algoritmos).

## 7. Decisões arquiteturais

- Um objeto por campo e por passo; ajuste em um passe por nível de passos com
  estado.
- Divisor 1 quando seria zero, registrado em `constant`.
- Quantis sempre exatos; limite explícito em vez de aproximação.
- Saída separa `original` de `transformed`; o manifesto carrega os parâmetros
  uma vez, em vez de repeti-los em cada linha.
- `preprocess` fica sob `traffic`, sem segunda CLI.

## 8. Resultados dos testes

Executados localmente:

| Verificação | Resultado |
|---|---|
| Suíte completa, Python 3.12.3 | 761 testes, OK, 1 ignorado (referência sklearn ausente) |
| Suíte completa, Python 3.10.22 | 761 testes, OK, 1 ignorado |
| Testes novos com NumPy e scikit-learn | OK, incluindo a comparação |
| Ruff 0.17.6 / mypy 2.4.1 | sem erros |
| Cobertura de ramos do pacote novo | 92% a 100% por arquivo (`coverage` 7.6.12) |

O CI do GitHub roda em `push` só na `main` e em pull requests; para esta branch
ele ainda **não foi executado**. Python 3.11 e 3.13 não foram testados.

## 9. Resultados dos benchmarks

Medido na revisão local `a7f87ee`, de código igual ao do commit `33f23b5`
(só diferia no `ci.yml`). CPython 3.12.3, Intel i5-2400S (4 CPUs), 15 repetições. A
máquina não estava ociosa (carga média 2,9), então trate os valores como ordem
de grandeza. Tabela completa, com média, desvio, percentis, CV, CPU e memória:
[`preprocessing_baseline.md`](../benchmarks/preprocessing_baseline.md).

Medianas com 100.000 registros:

| Operação | Registros/s | Observação |
|---|---:|---|
| `transform` de um algoritmo | 0,85–1,0 milhão | um valor por registro |
| `fit_robust` / `fit_standard` | 810 mil / 595 mil | pico alocado 4,6 MiB / constante |
| pipeline, `transform` | 40,7 mil | 4 campos, `log1p+robust` |
| pipeline, `fit` em lote / incremental | 38,5 mil / 31,2 mil | `log1p+standard`; parâmetros idênticos |
| pipeline, dois passes | 18,1 mil | dois passos com estado |
| JSON Lines de ponta a ponta | 17,7 mil (1,8 MB/s) | ler, transformar e serializar |

O pipeline custa bem mais que a conta: cada campo passa por validação em cada
passo. É o primeiro ponto a perfilar se o volume exigir.

## 10. Comparações com valores de referência

- `statistics` (biblioteca padrão): média, variâncias e quartis.
- NumPy e scikit-learn, instalados só num ambiente temporário: `log1p` com erro
  relativo até `1e-15`; os três scalers até `1e-9`, exceto o conjunto com
  deslocamento 1e9, até `1e-5`. Ficaram fora os conjuntos de um único valor e de
  magnitude 1e-100, que o scikit-learn trata como constantes.
- Valores fixados para regressão, conferidos com o scikit-learn.

## 11. Problemas encontrados durante o trabalho

- `build_timeline` emite contadores de protocolo dinâmicos; o adaptador passou a
  selecionar só os campos do schema.
- `--output` apontando para a entrada, com `--overwrite`, a destruiria; agora é
  recusado, com teste.
- Arredondamento da média em dados deslocados (limitação documentada).
- A contagem de testes no início do README (498) já estava desatualizada antes
  desta entrega e não foi alterada.

## 12. Limitações conhecidas

Ver [`PREPROCESSING.md`](../PREPROCESSING.md#9-limitações). Situação dos itens:

- **Implementado:** os quatro algoritmos, pipeline, schema, rastreabilidade,
  persistência, CLI, incremental e lotes.
- **Parcial:** memória limitada — `flows`/`hosts` carregam a captura e `robust`
  cresce com a referência. Tamanho de payload só via JSON Lines.
- **Não implementado:** inversa pela CLI, quantis aproximados, fusão de ajustes
  paralelos, componente em C e qualquer forma de ML.

## 13. Riscos técnicos

- Aplicar parâmetros a tráfego diferente da referência produz valores válidos,
  porém sem significado comparável.
- O fingerprint não autentica a origem do arquivo de parâmetros.
- A saída transformada contém endereços e portas; requer o mesmo cuidado da
  captura.

## 14. Compatibilidade

Comandos e formatos existentes inalterados; os 684 testes anteriores passam sem
modificação. Nenhuma dependência nova.

## 15. Reprodução

```bash
git checkout feature/preprocessing-engine
python3 -m unittest discover -s tests -t .
python3 benchmarks/preprocessing_benchmark.py --output /tmp/preprocessing
python3 benchmarks/preprocessing_benchmark.py --distributions
```

## 16. Próxima etapa sugerida

1. Abrir um pull request para rodar o CI em 3.10–3.13.
2. Extração de fluxos com memória limitada, usando `TrafficAnalyzer(retain=False)`.
3. Se o volume exigir, quantis aproximados como algoritmo **separado e nomeado**,
   com erro documentado.
4. Só depois definir o consumo por correlação ou detecção.
