# Estado da campanha

**Última atualização:** 2027-01-01, Fase 2 em andamento (M, V e geradores de C completos e testados).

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
- Fase 2, V: completo e testado (`executor_v.py`), reaproveitando a
  infraestrutura de M2.
- Fase 2, C: os 10 geradores prontos e testados
  (`gerador_c_tcp.py` para C01-C03, `gerador_c_app.py` para C04-C06,
  `gerador_c_estrutural.py` para C07-C10). Falta o comparador campo a
  campo com o TShark e o executor de C (que roda NEXUS + TShark na mesma
  captura, classifica cada divergência por causa, grava C.csv).
- Fase 2, D1: gerador completo e testado (`gerador_d1.py`) — as 8 bases
  de anomalia batem exatamente 10/10 com a verdade; os 8 perfis normais
  têm zero falsos positivos nas 8 regras avaliadas. Falta o EXECUTOR (que
  roda o NEXUS nos 5 níveis de perda de cada base, classifica VP/FP/FN/VN
  por (sessão, regra) e grava D1 em D.csv).
- Fase 2, D2: executor completo e testado (`executor_d2.py`) — já rodou
  de verdade contra serviço real (não precisa de gerador separado, D2 não
  produz captura). Resultado real já obtido: revocação 0% confirmada para
  `check_outdated_ssh`/`check_old_ssh_version` (20/20 casos testados).
  LIM-001 registrada (OpenSSL local não negocia TLS 1.0/1.1).

## Próximo passo

1. Escrever o executor de D1 (roda o NEXUS nos 5 níveis de perda de cada
   uma das 64 bases, classifica VP/FP/FN/VN por par (sessão, regra),
   grava D1.csv).
2. Escrever o comparador C × TShark (campo a campo, mapa da seção 4 do
   PROTOCOLO.md) e o executor de C.
3. Escrever a análise (Fase 5): bootstrap agrupado, IC de Wilson,
   correção de Holm, segundo cálculo independente das métricas principais.
4. Rodar 5% de cada campanha como piloto em `01_dados_brutos/extras/`,
   testar a análise contra um erro injetado de propósito, congelar o
   protocolo (tag local `protocolo-congelado`) e só então apresentar ao
   autor o resumo + tempo estimado, antes da Fase 3.

## Escopo restante (avaliação honesta)

D1/D2 (fault injection determinística por regra de diagnóstico + serviços
SSH/TLS falsos), a análise estatística completa e o dashboard em HTML
único são as partes mais trabalhosas que ainda faltam. Cada uma precisa
ser escrita E testada contra dado real antes de confiar nela — os dois
desvios já encontrados (M2 e C) mostram que isso não é opcional.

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
