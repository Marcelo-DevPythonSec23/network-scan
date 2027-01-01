# Estado da campanha

**Última atualização:** 2027-01-01, Fase 2 em andamento (M completo e testado).

## Onde parou

- Fase 0 e Fase 1: concluídas e commitadas (`c866e17`).
- Fase 2, M (M1 + M2): completo e testado.
  `ferramentas/{comum,amostrador_rss,gerador_m1,executor_m1,emissor_live,
  rede_isolada,executor_m2}.py`. M1 testado com 5 execuções reais; M2
  testado com execuções reais a 10.000 e 20.000 pps. Os dois escrevem na
  mesma tabela `M.csv` (esquema unificado em `comum.COLUNAS_M`).
  **Bug real encontrado e corrigido no próprio executor** (não no NEXUS):
  faltava `flush()` no arquivo principal após cada linha — uma interrupção
  podia perder dados "gravados". Corrigido nos dois executores.
  Falta: rodar o piloto oficial de M (5% = 12 de M1 + 8 de M2, 20 no total).
- Fase 2, V: ainda não escrita, mas reaproveita toda a infraestrutura de
  M2 (veth, `emissor_live.py`, `rede_isolada.py`) — deve ser rápida.
- Fase 2, C e D: nada escrito ainda além do levantamento de ferramentas
  reaproveitáveis (ver PROTOCOLO.md e o registro do agente de exploração).

## Próximo passo

1. Escrever o executor de V (reaproveita a infra de M2; métricas de
   vazão/latência em vez de memória; perfis `udp`/`tcp_http` em vez dos 4
   cenários de M).
2. Escrever os geradores de C (reaproveitando
   `tests/tools/generate_tcp_captures.py` e `generate_app_captures.py`,
   parametrizados por semente) e o comparador com o TShark.
3. Escrever os geradores de D1 (tráfego com anomalia/normal + perda
   simulada pós-captura) e D2 (serviços SSH/TLS falsos em namespace).
4. Rodar 5% de cada campanha como piloto em `01_dados_brutos/extras/`,
   testar a análise contra um erro injetado de propósito, congelar o
   protocolo (tag local `protocolo-congelado`) e só então apresentar ao
   autor o resumo + tempo estimado, antes da Fase 3.

## Lição da investigação de M2 (ver DESVIO-001 em DIARIO.md)

Ao medir estatísticas de um `traffic monitor --duration X --statistics-interval Y`,
sempre dar folga de alguns segundos entre `Y` (quando o instantâneo é
tirado) e a duração real do tráfego enviado por um processo separado —
há um atraso real (~0,3 s, mas tratar com folga maior) entre o monitor
emitir o evento `start` e o emissor de fato começar a mandar pacotes. Sem
essa folga, o instantâneo sai cedo demais e mostra uma "perda" que não é
real. Aplicar o mesmo cuidado no executor de V.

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
