# Referência de métricas

Toda métrica começa com um prefixo que diz sua família: `time.*`, `memory.*`,
`throughput.*`, `latency.*`, `output.*`, `diagnostic.*`, `live.*`, `data.*`,
`error.*`. O nome completo de cada métrica de cada caso está em
`measurements` no catálogo (`docs/TEST_CATALOG.md`); aqui está o que cada
família significa, sua fórmula e sua fronteira de medição.

## Tempo

| Métrica | Unidade | Fórmula / fronteira |
|---|---|---|
| `time.wall_seconds` | s | `time.perf_counter()` do início ao fim de `plan.run()` (ou do laço de eventos, nos casos com `events`). Não inclui a preparação da fixture (`setup_seconds`, à parte). |
| `time.cpu_seconds` | s | `resource.getrusage(...).ru_utime + ru_stime`, depois menos antes da mesma chamada. Inclui tempo de CPU de processos filhos só quando `plan.cpu_children` é verdadeiro (casos que chamam um binário externo, como `cli.monitor`). |
| `setup_seconds` | s | Preparação fora do cronômetro: ler a fixture do disco, montar o plano. Sempre reportado, nunca somado ao tempo medido. |

## Memória

| Métrica | Unidade | Fórmula / fronteira |
|---|---|---|
| `memory.rss_initial_bytes` | bytes | `VmRSS` de `/proc/self/status` logo antes de `plan.run()`. |
| `memory.rss_peak_bytes` | bytes | `VmHWM` (high-water mark) logo depois de `plan.run()`; o pico é resetado antes de cada execução escrevendo `5` em `/proc/self/clear_refs` (`memory.peak_reset` diz se isso funcionou — pode falhar por permissão, e aí o pico inclui picos de execuções anteriores no mesmo processo). |
| `memory.rss_final_bytes` | bytes | `VmRSS` depois de `gc.collect()` explícito pós-execução. |
| `memory.python_peak_bytes` | bytes | Só quando o caso pede (`memory.python_peak_bytes` em `measurements`): `tracemalloc` isolado, uma segunda execução do mesmo plano só para essa medida. **Não é a mesma coisa que RSS** — cobre só alocações rastreadas pelo alocador do CPython, não memória nativa (buffers C, mmap, etc.). Ver `docs/LIMITATIONS.md`. |
| `memory.growth_bytes_per_unit` | bytes/iteração | Inclinação de mínimos quadrados de RSS × número da iteração, em casos com `independent.iterations`. `None` com menos de 3 pontos. |
| `memory.growth_points` | lista de (iteração, bytes) | Série reduzida (no máx. ~200 pontos) para inspeção/gráfico, não para recalcular a inclinação (isso usa a série completa antes da redução). |

## Vazão

| Métrica | Unidade | Fórmula / fronteira |
|---|---|---|
| `throughput.packets_per_second` | pacotes/s | `plan.units["packets"] / time.wall_seconds`, só quando o tempo medido é > 0 e a execução não teve erro. Ausente nos casos de latência (onde o tempo de parede tem um significado diferente). |
| `throughput.bytes_per_second` | bytes/s | Idem, com `plan.units["bytes"]`. |
| `throughput.records_per_second` | registros/s | Idem, com `plan.units["records"]`. |

## Latência

| Métrica | Unidade | Fórmula / fronteira |
|---|---|---|
| `latency.count` | contagem | Número de amostras de latência coletadas (uma por evento, nos casos com `events`; ou repetições da operação inteira, nos demais — ver `latency.summary` abaixo). |
| `latency.summary` / `test_summary.p50`..`p99` | s | Percentil por **posto mais próximo** (nearest rank): `ordenados[round(n*p/100) - 1]` com arredondamento por `(n*p + 99) // 100 - 1`. Não é interpolação linear — dois métodos de percentil dão números ligeiramente diferentes; este framework usa sempre o mesmo, em `experiments/worker.py::percentiles` e `experiments/analysis/statistics.py::percentile`. |
| `diagnostic.latency_seconds` | s | Tempo do motor de diagnóstico para produzir o achado a partir dos streams/transações já prontos — **não é tempo humano de depuração**, é latência de uma função. |

## Diagnóstico (grupo C)

| Métrica | Significado |
|---|---|
| `diagnostic.detected_positive` | A regra disparou no cenário construído para disparar (bool). |
| `diagnostic.fired_negative` | A regra disparou no cenário de controle, onde não deveria (bool; `True` é falha). |
| `diagnostic.evidence_complete` | O achado positivo tem pacotes e evidência não vazios (bool). |

## Tráfego ao vivo (grupo D)

| Métrica | Unidade | Fórmula / fronteira |
|---|---|---|
| `live.captured` | pacotes | `stats["captured_packets"]` do relatório do pipeline. |
| `live.analyzed` | pacotes | `stats["analyzed_packets"]`. |
| `live.dropped_queue` | pacotes | `stats["loss"]["queue"]` — descartados por fila cheia, nunca confundidos com perda de captura do kernel. |
| `live.unaccounted` | pacotes | `captured - analyzed - dropped_queue`; deveria ser 0 num pipeline consistente (é um dos critérios de aceitação em vários casos). |
| `live.queue_high_water` | pacotes | Maior ocupação da fila observada. |
| `live.evicted_flows` | contagem | Fluxos removidos por `max_flows`. |
| `live.end_reason` | texto | Por que o `run()` terminou (`eof`, `stopped`, `error`). |

## Saída / gabarito

`output.*` varia por operação (ver `docs/TEST_CATALOG.md` e
`experiments/vocabulary.py::FIXTURES` para o gabarito de cada gerador); em
geral é uma contagem (`output.packets`, `output.flows`,
`output.dns_transactions`, ...) comparada ao valor conhecido da fixture
sintética (`same("output.X", "X")` no código dos casos), não um valor
estimado.

## Estatísticas agregadas (processed/test_summary.csv)

| Campo | Fórmula |
|---|---|
| `mean` | `math.fsum(valores) / n` |
| `median` | valor central; média dos dois centrais se `n` par |
| `stdev` / `variance` | amostral, `ddof=1`; `None` com menos de 2 execuções |
| `p50`/`p90`/`p95`/`p99` | posto mais próximo, mesma fórmula da seção de latência |
| `iqr` | `p75 - p25` |
| `cv` | `stdev / mean`; `None` se a média for 0 |
| `ci95_low`/`ci95_high` | IC 95% da **mediana**, bootstrap não-paramétrico (2000 reamostragens, semente fixa `20261231`), só com ≥ 3 execuções |

`n_runs` conta execuções com a métrica presente e numérica (bool e `NaN` não
contam); `n_missing` conta o resto. `source_run_ids` lista os `run_id` que
entraram no cálculo, para ir do agregado de volta ao dado bruto.

## Anomalias (processed/anomalies.csv)

Regra de Tukey: um valor é sinalizado quando `|valor - mediana| / IQR > 1.5`
(com `IQR > 0`; métricas constantes nunca geram anomalia, por definição).
Sinalizar **não remove** o ponto de nenhuma estatística agregada.
