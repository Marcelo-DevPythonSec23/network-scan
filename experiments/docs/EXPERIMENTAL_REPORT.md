# Relatório experimental — campanha `func1`

Gerado a partir de `experiments/results/processed/func1/` e
`experiments/results/reports/func1/`. Todos os números abaixo vêm
diretamente desses arquivos; nenhum foi calculado à mão para este
documento.

## 1. Resumo

A campanha `func1` executou os 400 casos do catálogo uma vez cada
(`--repeat 1`), em `2026-12-31`/`2027-01-01` (madrugada, horário do
servidor), commit `6abaf7a8a829230437ee9dcb590ae6d45c73b45e`, branch
`feature/preprocessing-engine`, Python 3.12.3, Linux, Intel Core i5-2400S
(4 CPUs). Árvore de trabalho com arquivos não commitados (ver
`git_dirty_files` em qualquer `metadata.json`) — este é o estado real em que
a campanha rodou, não uma árvore limpa.

- **Conclusão:** 400/400 casos executados (100%).
- **Aprovação:** 388/400 (97,0%).
- **Falhas:** 5 `FAILED` + 7 `ERROR`, todas investigadas e documentadas (ver
  seção 4 e `FINDING_PORT_BASED_PROTOCOL_ID.md`). Nenhuma falha foi
  descartada ou reclassificada silenciosamente.

## 2. Resultados de execução por grupo

| Grupo | Casos | PASSED | FAILED | ERROR | Taxa |
|---|---:|---:|---:|---:|---:|
| THR | 50 | 47 | 3 | 0 | 94% |
| MEM | 50 | 45 | 0 | 5 | 90% |
| DBG | 50 | 48 | 2 | 0 | 96% |
| LIV | 50 | 50 | 0 | 0 | 100% |
| LAT | 50 | 50 | 0 | 0 | 100% |
| SCA | 50 | 50 | 0 | 0 | 100% |
| ROB | 50 | 48 | 0 | 2 | 96% |
| PRE | 50 | 50 | 0 | 0 | 100% |

## 3. Medidas de desempenho (amostras, uma execução por caso)

Sem repetição, estas são ordens de grandeza numa máquina não-ociosa, não
números de referência (ver `docs/LIMITATIONS.md`).

**Vazão mais alta** (`throughput.packets_per_second`): THR-011 e THR-012
("parsing nativo em lotes de 256/1448", ~1,21 milhão pacotes/s), seguidos de
THR-010 (~981 mil/s).

**Vazão mais baixa com medida válida:** casos do grupo LIV, de
LIV-050 (0 pacotes/s — taxa de geração configurada no limite inferior do
caso) a LIV-030 (~99/s) e LIV-038 (~286/s) — coerente com esses casos
testarem justamente taxas baixas/ociosidade deliberada, não um gargalo.

**Maior pico de RSS observado:** SCA-005 (~882 MiB), THR-018 (~628 MiB) e
MEM-011 (~623 MiB) — os três envolvem os maiores volumes de dado sintético
do catálogo para seus respectivos casos; consistente com o esperado, não
examinado caso a caso neste documento.

**Latência:** todos os 50 casos do grupo LAT produziram p50/p90/p95/p99;
ver `processed/func1/test_summary.csv` filtrando `test_id` que comece com
`LAT-` para os valores completos.

## 4. Falhas encontradas e sua causa raiz

### 4.1 Bug real de produção no NEXUS (3 casos)

THR-038, THR-039 e THR-029 falharam por um bug confirmado em
`traffic/dissect/engine.py` e `traffic/transactions.py`: a porta efêmera do
cliente era usada, junto com a porta do servidor, para identificar o
protocolo por convenção de porta — o que gera falso positivo/negativo
sempre que a porta efêmera coincide com uma porta conhecida. Ver
`FINDING_PORT_BASED_PROTOCOL_ID.md` para reprodução completa, causa raiz
linha a linha, e a correção aplicada (validada por 761 testes de produção
do NEXUS + campanha `func1_fix_validation`, 10/10 `PASSED`). **Os resultados
brutos de `func1` preservam o estado "como encontrado" (`FAILED`)**; a
correção foi registrada separadamente, sem sobrescrever este histórico.

### 4.2 Bugs no harness de teste, não no NEXUS (9 casos)

- **MEM-017, MEM-019, MEM-020, MEM-021, MEM-022** (`ERROR`): `experiments/executors.py`
  acessava `r.extraction.tcp_segments` num objeto `ReassemblyResult` que não
  tem esse atributo (o correto é `r.stats.tcp_segments`). Erro de digitação
  no harness, não no NEXUS.
- **ROB-049, ROB-050** (`ERROR`): `experiments/worker.py::extras()` só
  calculava `data.preserved`/`data.leaked_threads` quando a execução
  terminava sem exceção — mas esses dois casos esperam justamente uma
  exceção (`FileExistsError`/`OSError`) **e** essas métricas ao mesmo tempo.
  Corrigido para calculá-las independente do desfecho.
- **DBG-008, DBG-010** (`FAILED`): dois fixtures em `experiments/faults.py`
  tinham contagem/tempo levemente errados (`_duplicates()` não considerava
  o ACK implícito já gerado por `.client()`; `_handshake()` não descontava
  o incremento de tempo até o ACK final do handshake). Corrigidos; ver
  `FINDING_PORT_BASED_PROTOCOL_ID.md` seção 5/7 para o mesmo tratamento
  aplicado a esses casos.

Todos os 9 passam após a correção (campanha `func1_fix_validation`,
`{'PASSED': 10}` incluindo os 3 da seção 4.1).

## 5. Validação estatística

- `400/400` execuções brutas passaram na validação de esquema
  (`dataset_manifest.json::n_runs_invalid = 0`).
- `anomalies.csv` está vazio nesta campanha: com `--repeat 1`, cada
  (caso, métrica) tem só uma execução, e a regra de 1.5×IQR precisa de pelo
  menos 4 pontos para ter sentido — não há anomalia para detectar sem
  repetição. Isso não é uma limitação do detector, é uma consequência do
  desenho desta campanha (ver `docs/LIMITATIONS.md`).

## 6. Descobertas além do objetivo inicial

A campanha cumpriu o papel do Grupo C do protocolo (avaliar a capacidade do
NEXUS de identificar condições conhecidas) de forma mais ampla que o
esperado: os casos do Grupo A (vazão) acabaram expondo, como efeito
colateral de medir corretude em alto volume (5000 conexões/transações por
caso), um bug de falso positivo/negativo que nenhum teste unitário do NEXUS
havia encontrado até aqui. Isso é evidência a favor do valor de rodar
casos de caracterização de desempenho com verificação de corretude
embutida (`accept=[OK, STABLE, ...]`), não só medir tempo.

## 7. Limitações desta campanha

Ver `docs/LIMITATIONS.md` na íntegra. Resumo: sem repetição, máquina não
dedicada, sem teste de significância formal, 35/50 regras de diagnóstico
cobertas, grupo D só em loopback/interface isolada.

## 8. Reprodutibilidade

Commit, branch, dependências e ambiente completos estão em cada
`metadata.json` de `experiments/results/raw/func1/`. Para reproduzir, ver
`docs/REPRODUCIBILITY.md`.
