# Protocolo experimental

## 1. Objetivos de pesquisa

Avaliar, com evidência reproduzível, a correção funcional, o desempenho, o
consumo de recursos, a capacidade diagnóstica, a escalabilidade e a robustez
do NEXUS (repositório Network Scanner, módulo `traffic/` + `preprocessing/`),
sem assumir nenhum limiar de velocidade nem afirmar resultado antes de medir.

## 2. Perguntas experimentais

- O NEXUS produz o resultado correto (segundo um gabarito construído
  independentemente da implementação) em cada operação testada? (Grupos A, G)
- Qual a vazão, em condições controladas, de cada etapa do pipeline? (A)
- Como memória (RSS e alocação Python) cresce com o volume processado? (B)
- O motor de diagnóstico identifica corretamente 35 das 50 regras e localiza
  15 defeitos injetados, com que latência e taxa de falso positivo/negativo? (C)
- Captura contínua sustenta a taxa oferecida sem perda descontrolada? (D)
- Qual a distribuição (não só a média) de latência em cada fronteira medida? (E)
- O comportamento é linear, sublinear ou degrada com o aumento de carga? (F)
- O NEXUS falha de forma segura e classificada diante de entrada adversa? (G)
- As transformações de pré-processamento batem com NumPy/scikit-learn dentro
  de uma tolerância documentada? (H)

## 3. Hipóteses

Cada caso com campo `hypothesis` no catálogo (`docs/TEST_CATALOG.md`) declara
uma hipótese falseável (ex.: "a regra dispara na condição e não dispara no
controle"). Casos de caracterização de desempenho (a maioria do grupo A) não
têm hipótese — o objetivo é medir, não confirmar um número esperado.

## 4. Variáveis

- **Independentes:** por caso, em `independent` no catálogo — tamanho de
  carga, protocolo, formato de arquivo, presença de um defeito específico,
  etc.
- **Controladas:** por caso, em `controlled` — tudo que poderia confundir o
  resultado e foi fixado (semente, formato de captura, distribuição de
  protocolos).
- **Dependentes (medidas):** listadas em `measurements` — tempo de parede,
  tempo de CPU, RSS inicial/pico/final, throughput, contagem de saída,
  latência (quando aplicável), métricas de diagnóstico.

## 5. Ambiente de teste

O primeiro ciclo de campanhas (`func1` e subsequentes) roda na máquina de
desenvolvimento do autor, com tráfego sintético (fixtures determinísticas,
sem rede externa) e, para o grupo D (tráfego ao vivo), `loopback` ou
interface isolada explicitamente configurada — nunca a rede local do
desenvolvedor sem autorização, e nunca um alvo de terceiros. Ver
`docs/REPRODUCIBILITY.md` para os detalhes de hardware/SO/Python registrados
em cada `metadata.json`.

## 6. Procedimento de execução

1. `python3 -m experiments.build_catalog` confirma os 400 casos e gera o
   catálogo.
2. `python3 -m experiments.runner run --all --campaign ID` roda a campanha
   inteira (ou `--group`/`--id` para um subconjunto).
3. Interrupção é segura: `--resume` completa só o que falta, sem duplicar
   nem sobrescrever execuções já gravadas.
4. `python3 -m experiments.analysis.analyze --campaign ID --report` produz
   os datasets processados e os relatórios.

## 7. Metodologia de medição

- Relógio monotônico de alta resolução (`time.perf_counter`) para tempo de
  parede; `resource.getrusage` para tempo de CPU.
- RSS e pico de RSS via `/proc/self/status` (`VmRSS`/`VmHWM`); ver
  `docs/LIMITATIONS.md` sobre o que isso não cobre (alocação nativa fora do
  processo, por exemplo).
- Aquecimento (`warmup`) só nas categorias onde o próprio caso o define
  (`measure=PERF`/repetições de operação estável); separado explicitamente
  da fase `measured` em `metadata.json::phase`.
- O coletor de recursos roda em paralelo, com intervalo de amostragem
  configurável (padrão 100 ms); ver `docs/METRICS_REFERENCE.md` para o que
  cada amostra contém.

## 8. Estratégia de repetição

A unidade de repetição é a **execução completa do caso** (uma run), nunca um
pacote ou registro processado dentro dela. `--repeat N` roda N execuções
independentes do mesmo caso, cada uma com seu próprio `run_id`. A primeira
campanha funcional (`func1`) usa `--repeat 1` (sem repetição) para validar
correção; campanhas futuras de caracterização de desempenho devem usar
`--repeat` >= 5 antes de relatar uma única medida de vazão/latência como
representativa — isto ainda não foi feito e é uma limitação registrada em
`docs/LIMITATIONS.md`.

## 9. Análise estatística

Ver `docs/METRICS_REFERENCE.md` para as fórmulas exatas. Resumo: média,
mediana, desvio e variância amostrais, percentis por posto mais próximo
(p50/p90/p95/p99), IQR, coeficiente de variação e um IC 95% da mediana por
bootstrap não-paramétrico sobre as execuções (quando há pelo menos 3).
Comparações entre configurações usam diferença de mediana e o delta de
Cliff como tamanho de efeito; nenhum teste de significância formal
(t, Mann-Whitney, etc.) é calculado — fazer isso exigiria escolher o teste
certo para cada métrica e não foi implementado nesta fase.

## 10. Ameaças à validade

- **Máquina não-ociosa:** os `metadata.json` registram `load_average` no
  início de cada execução; a campanha `func1` rodou numa máquina com outros
  processos ativos (ver qualquer `background_load_note`). Trate medidas de
  tempo/vazão como ordem de grandeza, não como número exato.
- **Sem repetição:** `func1` tem uma execução por caso; variância entre
  execuções do mesmo caso não foi medida.
- **Fixtures sintéticas:** tráfego gerado, não capturado de produção; a
  seção 4 de `FINDING_PORT_BASED_PROTOCOL_ID.md` mostra como isso já expôs um
  bug real (coincidência de porta efêmera), mas a representatividade do
  tráfego sintético para todo cenário real não está validada.
- **Cobertura parcial de diagnóstico:** 35 das 50 regras (ver
  `experiments/README.md`); as outras 15 não têm caso dedicado nesta versão.
