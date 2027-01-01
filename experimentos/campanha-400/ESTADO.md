# Estado da campanha

**Última atualização:** 2027-01-01, Fase 2 em andamento (M1 pronto, M2/V em construção).

## Onde parou

- Fase 0 e Fase 1: concluídas e commitadas (`c866e17`).
- Fase 2, M1: `ferramentas/{comum,amostrador_rss,gerador_m1,executor_m1}.py`
  escritos e testados (execução real de fumaça, não o piloto oficial).
  Faltam: rodar o piloto oficial de M1 (12 dos 240 testes, 5%).
- Fase 2, M2/V: infraestrutura de rede validada (par veth dentro de
  `unshare -Urn`, sem sudo, com dreno concorrente — ver DIARIO.md). Os
  executores de M2 e V em si ainda não foram escritos.
- Fase 2, C e D: nada escrito ainda além do levantamento de ferramentas
  reaproveitáveis (ver PROTOCOLO.md e o registro do agente de exploração).

## Próximo passo

1. Escrever o gerador/executor de M2 (captura ao vivo, par veth, emissor
   em processo e núcleo separados via `taskset`).
2. Escrever o gerador/executor de V (mesma infraestrutura de M2, métricas
   de vazão e latência em vez de memória).
3. Escrever os geradores de C (reaproveitando
   `tests/tools/generate_tcp_captures.py` e `generate_app_captures.py`,
   parametrizados por semente) e o comparador com o TShark.
4. Escrever os geradores de D1 (tráfego com anomalia/normal + perda
   simulada pós-captura) e D2 (serviços SSH/TLS falsos em namespace).
5. Rodar 5% de cada campanha como piloto em `01_dados_brutos/extras/`,
   testar a análise contra um erro injetado de propósito, congelar o
   protocolo (tag local `protocolo-congelado`) e só então apresentar ao
   autor o resumo + tempo estimado, antes da Fase 3.

## Decisões já tomadas (não reabrir sem registrar em DIARIO.md)

- VERSAO = `ecb8f97b3fc8062458c927f278e4499a2f289880` (branch
  `feature/preprocessing-engine`, após commit de congelamento). Branch da
  campanha: `experimentos/campanha-400`.
- pandoc ausente → só `relatorio.md`, sem `.odt`.
- `tc netem` funciona sem sudo dentro de `unshare -Urn`.

## Pendências conhecidas

- Confirmar empiricamente em D2 se o OpenSSL local recusa handshake
  TLS 1.0/1.1 (afeta se o bug de TLS é observável nesta máquina ou vira
  limitação de ambiente).
- `tests/tools/generate_app_captures.py` não é parametrizado por semente —
  precisa de adaptação (ou wrapper) para gerar 40 capturas distintas por
  família em C04/C05/C06.
