# Estado da campanha

**Última atualização:** 2027-01-01, Fase 2 em andamento (M, V, D2 e
geradores de C completos; D1 com executor pronto e 40/64 bases já
rodadas contra o NEXUS real).

**Leia primeiro, se for uma sessão nova:**
`/home/marcelo/projetos/scan/RELATORIO_CAMPANHA_400_CONTINUIDADE.md`
(raiz do repositório, fora desta pasta) — tem o raciocínio completo por
trás de cada achado, não só o resumo abaixo.

## Onde parou

- Fase 0 e Fase 1: concluídas e commitadas (`c866e17`).
- Fase 2, M (M1 + M2): completo e testado. Falta rodar o piloto oficial
  (5%).
- Fase 2, V: completo e testado.
- Fase 2, C: os 10 geradores prontos e testados contra NEXUS e TShark
  pontualmente. **Falta:** o comparador campo a campo com o TShark e o
  executor de C (que roda NEXUS + TShark na mesma captura, classifica
  cada divergência por causa, grava C.csv).
- Fase 2, D1: gerador E executor prontos (`gerador_d1.py`,
  `executor_d1.py`). **Já rodei 40 das 64 bases (200 das 320 linhas de
  D1) contra o NEXUS de verdade** — dados mantidos (não são teste de
  fumaça, usam o plano oficial sem alteração de protocolo). Resultado:
  todas as 32 bases de anomalia perfeitas a 0% de perda (vp=10,fp=0,fn=0,
  vn=30); achado real de que a perda cria falso positivo em
  `tcp.connection_refused` também (não só nas regras já citadas no
  CLAUDE.md original). **Faltam 24 bases** (os 6 perfis normais restantes:
  `cliente_lento`, `rajada`, `reordenacao_leve`, `handshake_lento`,
  `dns_repetido_legitimo`, `conexao_curta` — rodar
  `python3 executor_d1.py --continuar` sem `--limite-bases` completa).
- Fase 2, D2: executor completo, já rodou de verdade contra serviço real
  (revocação 0% confirmada para `check_outdated_ssh`/
  `check_old_ssh_version`, 20/20 casos). LIM-001 registrada e fechada
  (OpenSSL local não negocia TLS 1.0/1.1 — nem como cliente nem como
  servidor, confirmado com teste isolado fora do NEXUS). **Falta:** rodar
  os 80 casos completos oficialmente (só rodei amostras de validação +
  os 20 SSH-antiga + parte dos SSH-atual).

## Próximo passo

1. Terminar D1: `python3 experiments/campanha-400/ferramentas/executor_d1.py --continuar`
   (sem limite) completa as 24 bases restantes.
2. Rodar D2 por completo (80 casos).
3. Escrever o comparador C × TShark (campo a campo, mapa da seção 4 do
   PROTOCOLO.md) e o executor de C.
4. Escrever a análise (Fase 5 adiantada): bootstrap agrupado, IC de
   Wilson, correção de Holm, segundo cálculo independente.
5. Rodar 5% de cada campanha como piloto formal em `01_dados_brutos/extras/`
   (M e V ainda não tiveram piloto formal — só validação pontual).
6. Testar a análise contra um erro injetado de propósito.
7. Congelar o protocolo (tag local `protocolo-congelado`).
8. Checkpoint obrigatório com o autor (resumo + tempo estimado) — só
   depois disso começa a Fase 3 de coleta oficial.

## Decisões já tomadas (não reabrir sem registrar em DIARIO.md)

- VERSAO = `ecb8f97b3fc8062458c927f278e4499a2f289880` (branch
  `feature/preprocessing-engine`, após commit de congelamento). Branch da
  campanha: `experimentos/campanha-400`.
- pandoc ausente → só `relatorio.md`, sem `.odt`.
- `tc netem` funciona sem sudo dentro de `unshare -Urn`.
- OpenSSL local não serve TLS 1.0/1.1 (LIM-001) — os 20 casos
  `D2-tls-obsoleta-*` ficam `status=falha_ambiente`, não inventar resposta.
- D1: as 5 linhas de perda de uma mesma base usam a semente da linha
  `perda_pct=0` como semente canônica (não a semente individual de cada
  linha) — ver nota de design em DIARIO.md, seção do executor de D1.

## Armadilhas já conhecidas (ver RELATORIO_CAMPANHA_400_CONTINUIDADE.md seção 8 para a lista completa)

- Nunca usar `tcpdump -Z root` dentro de `unshare -Urn` sem privilégio
  real (quebra a permissão de sinal do processo pai). Usar
  `comum.capturar_af_packet()`.
- Sempre dar folga de tempo entre `--statistics-interval`/`--duration` do
  monitor e a duração real do tráfego de um processo separado, senão
  aparece perda que não é real.
- `.gitignore` da campanha cobre `entradas*/*.pcap` e `*.json` (qualquer
  pasta que comece com "entradas") — os dados de ENTRADA (regeneráveis
  por semente) não são versionados; os de SAÍDA (`saidas*/`, `*.csv`) são.
