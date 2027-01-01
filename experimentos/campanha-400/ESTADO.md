# Estado da campanha

**Última atualização:** 2027-01-01, Fase 2 quase completa (M e V têm
ferramentas prontas mas sem piloto formal; C, D1 e D2 completos e com
análise estatística já escrita para essas três; falta o módulo de
análise de M/V, o piloto formal, o teste de erro injetado e o
congelamento do protocolo).

**Leia primeiro, se for uma sessão nova:**
`/home/marcelo/projetos/scan/RELATORIO_CAMPANHA_400_CONTINUIDADE.md`
(raiz do repositório, fora desta pasta) — tem o raciocínio completo por
trás de cada achado, não só o resumo abaixo.

## Onde parou

- Fase 0 e Fase 1: concluídas e commitadas (`c866e17`).
- Fase 2, M (M1 + M2): ferramentas completas e testadas pontualmente.
  Falta rodar o piloto oficial (5%) e escrever a análise (`analisar_m.py`).
- Fase 2, V: ferramentas completas e testadas pontualmente. Falta o
  piloto oficial (5%) e a análise (`analisar_v.py`).
- Fase 2, C: **completo**. `comparador_c.py` (campo a campo, NEXUS x
  TShark x verdade do gerador) + `executor_c.py`, 400/400 linhas em
  `C.csv`, todas `status=ok`. `analisar_c.py` e `analisar_c_campo.py`
  escritos e rodados — `C_concordancia_familia.csv` e
  `C_concordancia_campo.csv` em `02_dados_analisados`.
  **H1 sustentada**: pior limite inferior do IC95% por bootstrap
  agrupado por captura, entre as 9 famílias avaliadas (C10 fora de H1),
  é 100%, acima do `X_CONCORDANCIA` de 99%. Dois bugs do comparador
  encontrados e corrigidos (DESVIO-009: `.get()` com valor `None`, e
  escopo do campo ALPN em TLS 1.3 — este último revelou LIM-002,
  limitação real do protocolo, não bug). As 40 linhas antigas de C06
  (pré-correção) foram movidas para `invalidados/`, com autorização do
  autor, e C06 foi re-rodada (40/40 ok, 100% de concordância).
- Fase 2, D1: **completo**. 320/320 linhas de D1.csv, todas as 64 bases
  rodadas contra o NEXUS de verdade, verificação exaustiva sem
  divergência. `analisar_d1.py` escrito e rodado —
  `D1_matriz_confusao.csv` e `D1_diferenca_perda_h2.csv` em
  `02_dados_analisados`, com segundo cálculo independente conferido
  (sem divergência) e bootstrap agrupado por base.
- Fase 2, D2: **completo**. 80/80 casos rodados oficialmente dentro de
  `unshare -Urn`. `analisar_d2.py` escrito e rodado —
  `D2_deteccao_servicos.csv` em `02_dados_analisados`.
- Módulo de estatística (`ferramentas/estatistica.py`): escrito e
  testado com injeção de erro deliberada (segundo cálculo independente
  de mediana/proporção, Wilson, bootstrap agrupado, correção de Holm,
  MCC). Falta só testar os próprios scripts `analisar_*.py` contra um
  erro injetado de propósito (ponto 4 abaixo), que é diferente de testar
  a biblioteca de estatística em si (já feito).
- **Plataforma de análise interativa** (`plataforma/`, fora da estrutura
  01-02-03 original, entrega adicional pedida pelo autor): backend em
  `http.server` (sem dependência nova) + frontend em HTML/CSS/JS puro
  com gráficos SVG nativos. Rodando em `localhost:8420`, testada no
  navegador (desktop e mobile), sem erro de console. Cobre D1, D2 e C
  com dado real; M e V mostram aviso explícito de "sem dados" em vez de
  gráfico vazio ou inventado.

## Próximo passo

1. Escrever `analisar_m.py`/`analisar_v.py` (vão ficar vazios/pendentes
   até M e V terem coleta oficial, mas o esqueleto já pode existir).
2. Rodar 5% de cada campanha como piloto formal em `01_dados_brutos/extras/`
   (M e V ainda não tiveram piloto formal — só validação pontual; D1, D2
   e C já estão 100% rodados, bem além do piloto).
3. Testar os scripts de análise (`analisar_d1.py` etc.) contra um erro
   injetado de propósito — diferente de já ter testado a biblioteca
   `estatistica.py` isoladamente.
4. Congelar o protocolo (tag local `protocolo-congelado`).
5. Checkpoint obrigatório com o autor (resumo + tempo estimado pelo
   piloto) — só depois disso começa a Fase 3 de coleta oficial dos 1.600
   testes.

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
- ALPN negociado em TLS 1.3 não entra na comparação de C06 (LIM-002,
  inobservável por captura passiva — confirmado com NEXUS e TShark).
- Sem `pip`/`venv` disponíveis no ambiente (e sem `sudo` pedido só para
  isso) — a plataforma de análise usa só biblioteca padrão
  (`http.server`), não FastAPI.

## Armadilhas já conhecidas (ver RELATORIO_CAMPANHA_400_CONTINUIDADE.md seção 8 para a lista completa)

- Nunca usar `tcpdump -Z root` dentro de `unshare -Urn` sem privilégio
  real (quebra a permissão de sinal do processo pai). Usar
  `comum.capturar_af_packet()`.
- Sempre dar folga de tempo entre `--statistics-interval`/`--duration` do
  monitor e a duração real do tráfego de um processo separado, senão
  aparece perda que não é real.
- Ao gerar tráfego real para captura, sempre iniciar a captura
  (`iniciar_captura_af_packet`) ANTES do tráfego, nunca depois
  (DESVIO-007) — e usar um `SO_RCVBUF` generoso para rajadas de várias
  conexões simultâneas (DESVIO-008).
- `.gitignore` da campanha cobre `entradas*/*.pcap` e `*.json` (qualquer
  pasta que comece com "entradas") — os dados de ENTRADA (regeneráveis
  por semente) não são versionados; os de SAÍDA (`saidas*/`, `*.csv`) são.
- `.get(chave, valor_padrao)` em Python só cobre CHAVE ausente, não
  cobre chave presente com valor `None` (DESVIO-009) — usar
  `.get(chave) or valor_padrao` quando o valor pode ser `None` de propósito.
