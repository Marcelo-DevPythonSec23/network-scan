# Dicionário de dados

Gerado por `experiments/build_schemas.py`; não editar à mão. `null` significa indisponível, nunca zero.

## `case` — Definição de um caso experimental

| Campo | Tipo | Obrigatório | Significado |
|---|---|---|---|
| `id` | string | sim | ID estável |
| `category` | string | sim | grupo |
| `description` | string | sim | o que o caso exercita |
| `objective` | string | sim | por que se mede |
| `hypothesis` | string ou null | sim | hipótese falseável, quando houver |
| `operation` | string | sim | operação do vocabulário |
| `input` | object | sim | gerador e parâmetros |
| `controlled` | object | sim | variáveis controladas |
| `independent` | object | sim | variáveis independentes |
| `expected` | string | sim | resultado esperado |
| `acceptance` | array | sim | triplas [métrica, operador, valor] |
| `measurements` | array | sim | métricas coletadas |
| `timeout_seconds` | integer | sim | limite por execução, s |
| `requires` | array | sim | capacidades exigidas; ausência gera SKIPPED |
| `failure_classes` | array | sim | classes de falha aplicáveis |
| `reproducibility` | object | sim | semente e hash de entrada |

## `run_metadata` — metadata.json de uma execução

| Campo | Tipo | Obrigatório | Significado |
|---|---|---|---|
| `campaign_id` | string | sim | identificador único da campanha |
| `test_id` | string | sim | ID estável do caso |
| `run_id` | string | sim | identificador único da execução |
| `schema_version` | string | sim | versão do esquema |
| `case_sha256` | string | sim | hash da definição do caso |
| `started_utc` | string | sim | início, ISO 8601 UTC |
| `phase` | string | sim | aquecimento ou medição |
| `repetition` | integer | sim | índice da repetição |
| `order_index` | integer | sim | posição na ordem aleatorizada |
| `seed` | integer | sim | semente |
| `fixture_sha256` | string ou null | sim | hash da entrada gerada |
| `arguments` | array | sim | linha de comando do runner |
| `config_sha256` | string ou null | sim | hash da configuração |
| `sampling_interval_ms` | integer ou null | sim | intervalo do coletor; null se desligado |
| `git_commit` | string ou null | sim | commit do código medido |
| `git_branch` | string ou null | sim | branch |
| `git_dirty_files` | array ou null | sim | saída de git status --porcelain |
| `git_diff_sha256` | string ou null | sim | hash do diff não commitado |
| `framework_version` | string | sim | versão do framework |
| `framework_sha256` | string | sim | hash do código do framework que executou |
| `nexus_version` | string ou null | sim | versão do NEXUS |
| `dependencies` | object | sim | pacote → versão |
| `python` | string | sim | versão do Python |
| `os` | string | sim | sistema e kernel |
| `cpu_model` | string ou null | sim | modelo da CPU |
| `cpu_count` | integer ou null | sim | CPUs lógicas |
| `cpu_governor` | string ou null | sim | governor de frequência |
| `ram_bytes` | integer ou null | sim | RAM total |
| `ram_available_bytes` | integer ou null | sim | RAM disponível no início |
| `disk_free_bytes` | integer ou null | sim | disco livre |
| `load_average` | array ou null | sim | carga 1/5/15 min no início |
| `network_interface` | string ou null | sim | interface usada (casos ao vivo) |
| `background_load_note` | string ou null | sim | o que se sabe sobre outros processos |

## `sample` — uma linha de samples.jsonl

| Campo | Tipo | Obrigatório | Significado |
|---|---|---|---|
| `run_id` | string | sim | identificador único da execução |
| `t_monotonic_ns` | integer | sim | relógio monotônico |
| `metric` | string | sim | nome da métrica |
| `value` | number ou null | sim | valor; null se indisponível |
| `unit` | string | sim | unidade |
| `source` | string | sim | origem da medida, p.ex. /proc/self/status |

## `event` — uma linha de events.jsonl

| Campo | Tipo | Obrigatório | Significado |
|---|---|---|---|
| `run_id` | string | sim | identificador único da execução |
| `t_monotonic_ns` | integer | sim | relógio monotônico |
| `level` | string | sim | severidade |
| `kind` | string | sim | tipo do evento |
| `message` | string | sim | texto |
| `data` | object | não | dados estruturados |

## `result` — result.json de uma execução

| Campo | Tipo | Obrigatório | Significado |
|---|---|---|---|
| `campaign_id` | string | sim | identificador único da campanha |
| `test_id` | string | sim | ID estável do caso |
| `run_id` | string | sim | identificador único da execução |
| `status` | string | sim | desfecho |
| `failure_class` | string ou null | sim | classe da falha |
| `reason` | string ou null | sim | obrigatório quando o status não é PASSED |
| `assertions` | array | sim | resultado de cada critério |
| `metrics` | object | sim | métricas escalares da execução |
| `setup_seconds` | number ou null | sim | preparação, fora da medida |
| `finished_utc` | string | sim | fim, ISO 8601 UTC |

## `test_summary` — linha de processed/test_summary.csv

| Campo | Tipo | Obrigatório | Significado |
|---|---|---|---|
| `campaign_id` | string | sim | identificador único da campanha |
| `test_id` | string | sim | ID estável do caso |
| `metric` | string | sim | métrica |
| `unit` | string | sim | unidade |
| `n_runs` | integer | sim | execuções medidas usadas |
| `n_missing` | integer | sim | execuções sem a métrica |
| `mean` | number ou null | sim | média |
| `median` | number ou null | sim | mediana |
| `min` | number ou null | sim | mínimo |
| `max` | number ou null | sim | máximo |
| `stdev` | number ou null | sim | desvio amostral |
| `variance` | number ou null | sim | variância amostral |
| `p50` | number ou null | sim | posto mais próximo |
| `p90` | number ou null | sim | idem |
| `p95` | number ou null | sim | idem |
| `p99` | number ou null | sim | idem |
| `iqr` | number ou null | sim | Q3 - Q1 |
| `cv` | number ou null | sim | stdev/mean |
| `ci95_low` | number ou null | sim | IC 95% da mediana (bootstrap sobre execuções) |
| `ci95_high` | number ou null | sim | idem |
| `source_run_ids` | string | sim | IDs de origem separados por espaço (rastreabilidade) |

## `group_summary` — linha de processed/group_summary.csv

| Campo | Tipo | Obrigatório | Significado |
|---|---|---|---|
| `campaign_id` | string | sim | identificador único da campanha |
| `category` | string | sim | grupo |
| `n_cases` | integer | sim | casos do grupo no catálogo |
| `n_passed` | integer | sim | casos com todas as execuções PASSED |
| `n_failed` | integer | sim | casos com ao menos uma execução FAILED |
| `n_error` | integer | sim | casos com ao menos uma execução ERROR |
| `n_skipped` | integer | sim | casos com ao menos uma execução SKIPPED |
| `n_timeout` | integer | sim | casos com ao menos uma execução TIMEOUT |
| `n_not_executed` | integer | sim | casos sem nenhuma execução registrada |
| `pass_rate` | number ou null | sim | n_passed / n_cases |

## `anomaly` — linha de processed/anomalies.csv

| Campo | Tipo | Obrigatório | Significado |
|---|---|---|---|
| `campaign_id` | string | sim | identificador único da campanha |
| `test_id` | string | sim | ID estável do caso |
| `metric` | string | sim | métrica |
| `run_id` | string | sim | identificador único da execução |
| `value` | number | sim | valor observado |
| `median` | number | sim | mediana do caso/métrica |
| `iqr` | number | sim | Q3 - Q1 do caso/métrica |
| `deviation_iqr` | number | sim | distância à mediana, em IQRs (0 quando iqr=0) |
| `rule` | string | sim | critério de detecção |

## `dataset_manifest` — processed/dataset_manifest.json

| Campo | Tipo | Obrigatório | Significado |
|---|---|---|---|
| `campaign_id` | string | sim | identificador único da campanha |
| `generated_utc` | string | sim | quando o processamento rodou, ISO 8601 UTC |
| `analyzer_version` | string | sim | versão de experiments/analysis |
| `source_raw_path` | string | sim | caminho dos dados brutos de origem |
| `n_runs_total` | integer | sim | linhas result.json lidas |
| `n_runs_valid` | integer | sim | linhas que passaram na validação de esquema |
| `n_runs_invalid` | integer | sim | linhas rejeitadas, com motivo em validation_errors |
| `validation_errors` | array | sim | até 50 primeiros erros de validação |
| `outputs` | array | sim | arquivos gerados nesta execução |
