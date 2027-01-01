# NEXUS — Fase 0: inspeção do repositório e desenho experimental

Data: 2026-12-31. Nenhum arquivo de produção foi alterado. Nenhum dos 400 casos foi implementado ou executado.

Marcação usada: **[F]** fato verificado nesta inspeção; **[I]** inferência; **[P]** proposta, sujeita a revisão.

## 1. Estado do repositório [F]

- Branch `feature/preprocessing-engine`, commit `6abaf7a8a829230437ee9dcb590ae6d45c73b45e`.
- 28 entradas não rastreadas em `git status --porcelain` antes desta fase (`CLAUDE.md`, relatórios em `docs/`, `traffic_baseline.*`). Esta fase acrescenta `experiments/`.
- 190 arquivos rastreados; 34.741 linhas em `.py`/`.c`.
- `experiments/` não existia. Há um diretório `analysis/` vazio na raiz, não rastreado.

## 2. Ambiente [F]

| Item | Valor |
|---|---|
| CPU | Intel i5-2400S 2,50 GHz, 4 CPUs lógicas, governor `schedutil` |
| RAM / swap | 3,7 GiB (1,4 GiB disponíveis na inspeção) / 3,9 GiB |
| Disco livre | 36 GiB |
| SO / Python | Linux 7.0.0-56-generic x86_64 / CPython 3.12.3 |
| Ferramentas | TShark 4.2.2, tcpdump 4.99.4, libpcap 1.10.4, GCC 13.3.0 |
| Ausentes | pytest, numpy, scikit-learn, pandas, streamlit, plotly, scapy |
| Captura sem root | `unshare -rn` funciona |
| Relógio | `perf_counter` = CLOCK_MONOTONIC, resolução nominal 1 ns |
| Carga | não ociosa: navegador (Brave) em execução |

## 3. Arquitetura relevante [F]

- Pipeline contínuo (`traffic/pipeline.py`): captura → fila limitada → decodificação → fluxos → análise → eventos. Uma thread captura e uma consome. Não há concorrência de análise configurável.
- Perdas contadas separadamente: kernel, interface e fila. Política `drop` em captura ao vivo e `block` em arquivo, no modo `auto`.
- `TrafficAnalyzer` (`traffic/analysis.py`) é o motor único para arquivo e captura contínua.
- Há **dois caminhos de captura**: `traffic monitor` (usa `CapturePipeline`) e `traffic live` (`capture_live` da libpcap, com alternativa por raw socket em `traffic/capture.py`, que exige root). O grupo LIV deve declarar qual mede.
- Diagnóstico: **50 regras** confirmadas por importação de `RULES` (dns 11, tcp 8, performance 8, tls 8, http 6, network 3, link 3, capture 2, protocol 1). Status: OBSERVATION 27, CONFIRMED 16, INFERENCE 6, HYPOTHESIS 1.
- Extensão nativa `native/traffic_fast.c`, com `.so` compilada e ativa nesta máquina.
- Benchmarks existentes: `benchmarks/traffic_benchmark.py` e `benchmarks/preprocessing_benchmark.py`. Reaproveitáveis: cenários sintéticos com semente, SHA-256 das capturas, processo isolado por operação e checagem de equivalência entre variantes.

## 4. Testes existentes [F]

Executados com `unittest`, sem gravar bytecode:

| Conjunto | Executados | Resultado |
|---|---:|---|
| `tests/unit` | 372 | OK, 1 pulado (comparação com scikit-learn: pacotes ausentes) |
| `tests/integration` | 389 | OK |

Ruff, mypy, cobertura, fuzzing nativo sob sanitizers e a matriz Python 3.10–3.13 **não** foram executados. Foi emitido um `ResourceWarning` (arquivo não fechado em `tests/unit/test_traffic_analysis.py:323`).

Esses 761 testes são distintos dos 400 casos experimentais e dos testes do próprio framework.

## 5. Achados que afetam a validade científica

### 5.1 O baseline de tráfego não é rastreável [F]
`docs/benchmarks/traffic_baseline.*` registra commit `5dedfdd` com `git_dirty: True`, não está versionado e não contém as operações `analyze`, `dissect` e `cli_monitor` que o script atual define. Entre `5dedfdd` e o HEAD mudaram 34 arquivos em `traffic/` e `native/`. **[I]** O código exato medido não pode ser reconstruído; o arquivo não serve como linha de base para comparações.

### 5.2 Baseline de pré-processamento [F]
Registra `a7f87ee`, que não é ancestral do HEAD, mas não há diferença em `preprocessing/` nem no script entre os dois. Se a árvore estava limpa na medição, o registro não informa.

### 5.3 `traffic follow` × TShark não é comparação equivalente [I]
O baseline lado a lado mede o processo completo do NEXUS contra TShark extraindo apenas `tcp.analysis.flags`. A seção 9 do protocolo proíbe concluir qual é mais rápido a partir disso. A coluna de memória também mistura `tracemalloc` (operações internas) com pico de RSS (processos).

### 5.4 O histograma interno de latência é grosseiro [F]
`LatencyHistogram` usa faixas em potências de dois e devolve o limite superior, só de p50 e p99. Em 100.000 amostras lognormais sintéticas (semente 20261231):

| Percentil | Exato | Histograma | Razão |
|---|---:|---:|---:|
| p50 | 74,8 µs | 128,0 µs | 1,71 |
| p99 | 485,3 µs | 512,0 µs | 1,06 |

**[P]** Os grupos LAT e LIV devem coletar amostras brutas no harness, sem alterar a produção, e não usar esses campos como medida. A viabilidade da instrumentação externa por pacote ainda precisa ser demonstrada, junto com seu custo.

### 5.5 Ruído desta máquina [F]
Piloto: `analyze_capture`, cenário `medium` (19.506 pacotes), 8 processos × 10 iterações após 1 aquecimento.

- Medianas por processo: 582 a 754 ms; mediana geral 658,9 ms.
- CV entre processos: **11,0 %**; CV intraprocesso (mediana dos 8): 6,6 %.
- Load average de 1,65 para 2,60 durante o piloto (o próprio piloto contribui).

**[I]** Iterações de um mesmo processo não substituem repetições independentes: a unidade de repetição deve ser o processo. Supondo CV de 11 % e aproximação normal, um IC 95 % de ±5 % sobre a média exige cerca de 19 processos ((1,96 × 11 / 5)² ≈ 18,6). Com n = 8, a estimativa do CV é ela própria incerta, e não foi separado quanto vem de carga externa, frequência da CPU ou do interpretador.

Evidência: `phase0_evidence/` (`pilot.py`, `pilot_raw.json`, `hist.py`). `pilot.py` tem o caminho do repositório fixo e grava no diretório em que estiver.

### 5.6 Capacidades indisponíveis [F]
Sem numpy/scikit-learn, os casos PRE de referência seriam SKIPPED. **[P]** Criar um ambiente virtual isolado só para desenvolvimento experimental; exige baixar pacotes e, portanto, sua autorização.

## 6. Desenho experimental preliminar [P]

**Questões**

- Q1. Como tempo e memória crescem com pacotes, fluxos e registros?
- Q2. Quais regras detectam a condição construída e quais disparam sem ela?
- Q3. A partir de que taxa oferecida há perda, e em qual estágio (kernel ou fila)?
- Q4. Entradas malformadas produzem erro classificado, sem perda de dados nem consumo descontrolado?
- Q5. As transformações concordam com uma implementação de referência dentro da tolerância declarada?

**Hipóteses iniciais, falseáveis**

- H1. O tempo de `analyze_capture` cresce linearmente com o número de pacotes, mantida a composição (rejeitar se o expoente do ajuste log-log tiver IC 95 % fora de 0,9–1,1).
- H2. No modo `drop`, `capturados = analisados + descartados na fila` em toda execução encerrada normalmente.
- H3. Nenhuma regra dispara no controle negativo construído para ela.

**Controles**

- Repetição por processo independente: 20 por padrão, configurável; 1 aquecimento descartado.
- Ordem aleatorizada com semente registrada; carga, governor e memória disponível anotados por execução.
- Amostragem de recursos a 100 ms, com experimento A/B do custo do coletor. Execuções mais curtas que alguns intervalos precisam de medida de pico pelo SO, não por amostragem.
- Falhas, timeouts e outliers ficam nos dados brutos.

**Identidade dos 400 casos**
**[P]** Cada caso é uma tupla única (operação, condição, asserção); o validador do framework rejeita duplicatas. Repetição não conta como caso.

**Gabarito do grupo DBG**
A condição esperada vem da construção dos pacotes (`tests/tools/packets.py` como base), nunca da saída do motor. Cobrir positivo e negativo das 50 regras daria 100 casos; o grupo tem 50 e também precisa de falhas de arquivo, configuração e plugins. **[P]** Selecionar um subconjunto de regras estratificado por categoria e declarar as não cobertas.

## 7. Limites desta inspeção

Não foram auditados em profundidade: remontagem TCP, dissectores, motor de pré-processamento, carregamento de plugins nem a correspondência entre README/`docs/` e o código. Opções de lote, caminhos IPv6 na extensão nativa e exportadores CSV precisam ser confirmados antes de virarem casos em THR.

## 8. Próximo passo

Fase 1: esquemas de dados e catálogo dos 400 casos, com o validador (contagem, distribuição, unicidade).

## Atualização após a Fase 1 (2026-12-31)

A seção 5.6 deixou de valer: numpy 2.6.0, scikit-learn 1.10.0, pandas 3.1.2,
plotly 7.3.0 e streamlit 1.69.0 foram instalados em `experiments/.venv` (versões
completas em `requirements-analysis.lock`). Nesse ambiente, os 372 testes
unitários passam sem nenhum pulado, inclusive o diferencial com scikit-learn.
