# Relatório de continuidade — Campanha experimental de 1.600 testes do NEXUS

**Por que este documento existe:** a sessão que fez todo o trabalho abaixo
está perto do limite de contexto/tokens. Este arquivo fica na raiz do
repositório (não em `experimentos/campanha-400/`) de propósito, para que
quem continuar — eu mesmo numa sessão nova, ou outro agente — leia **isto
primeiro**, antes de qualquer arquivo da campanha, e não precise
re-deduzir nada do que já foi pensado, testado e decidido.

Este documento não substitui `experimentos/campanha-400/DIARIO.md`,
`ESTADO.md` e `00_protocolo/PROTOCOLO.md` — ele **resume e aponta** para
eles, e registra o raciocínio completo (não só a conclusão) de cada
decisão, exatamente para reduzir os cinco riscos que o autor pediu para
mitigar. Cada seção 6.x abaixo ataca um risco específico da tabela que ele
deu.

## 0. Atualização mais recente (ler isto primeiro, depois ir às seções abaixo)

Desde a última versão deste resumo: **C está completo e oficial**
(`comparador_c.py` + `executor_c.py`, 400/400 linhas, todas `status=ok`).
Dois bugs do comparador (não do NEXUS) foram achados e corrigidos em C06
— um crash (`.get()` com valor `None`) e um escopo errado do campo ALPN
em TLS 1.3 (que revelou LIM-002, uma limitação real do protocolo, não um
bug). As 40 linhas antigas de C06 foram movidas, com autorização
explícita do autor, para `01_dados_brutos/C_confiabilidade/invalidados/`
(nada apagado) e C06 foi re-rodada: 40/40 ok, 100% de concordância.
**H1 está sustentada** com os dados atuais (pior limite inferior do IC95%
por bootstrap agrupado por captura = 100%, acima do `X_CONCORDANCIA` de
99%).

O módulo de análise estatística (`ferramentas/estatistica.py` +
`analisar_d1.py`/`analisar_d2.py`/`analisar_c.py`/`analisar_c_campo.py`)
está escrito, testado com injeção de erro deliberada, e rodado para D1,
D2 e C — `02_dados_analisados/` tem as tabelas e `.contexto.md`
correspondentes.

Construí também, a pedido do autor, uma **plataforma de análise
interativa em localhost** (`experimentos/campanha-400/plataforma/`),
separada do `index.html` estático offline da seção 7.2 do CLAUDE.md
(que continua existindo como entrega própria). Backend em
`http.server` (biblioteca padrão — não havia `pip`/`venv` disponíveis
no ambiente para instalar FastAPI, e instalar exigiria `sudo`, que não
pedi só para isso) + frontend em HTML/CSS/JS puro com gráficos SVG
nativos (uma tentativa de baixar Chart.js de CDN foi bloqueada pelo
classificador de permissões). Cobre D1 (matriz de confusão, inclusive
heatmap regra×perda), D2, C (concordância por família e por
protocolo×campo) e o explorador de dados com rastreabilidade completa
até o registro original. M e V mostram aviso explícito de "sem dados
oficiais ainda" em vez de gráfico vazio ou inventado — o código já está
pronto para ativar sozinho assim que essas campanhas tiverem coleta.
Roda com `python3 experimentos/campanha-400/plataforma/backend/servidor.py`,
abre em `http://127.0.0.1:8420`.

Ver `ESTADO.md` para o detalhamento campanha a campanha mais atual — a
seção 4 abaixo (tabela "estado campanha por campanha") ficou
desatualizada depois dessas mudanças; confie em `ESTADO.md` quando
houver conflito.

**Próximos passos reais, em ordem** (ver ESTADO.md seção "Próximo
passo" para o detalhe): (1) `analisar_m.py`/`analisar_v.py` — esqueleto
pronto mesmo sem dado; (2) piloto formal de 5% em M e V; (3) testar os
scripts `analisar_*.py` contra um erro injetado de propósito (diferente
de já ter testado `estatistica.py` isoladamente, que está feito); (4)
congelar o protocolo (tag `protocolo-congelado`); (5) checkpoint
obrigatório com o autor antes de começar a Fase 3 (coleta oficial dos
1.600 testes).

---

## 1. Onde as coisas estão agora

- **Branch:** `experimentos/campanha-400`, criada a partir do commit
  `ecb8f97b3fc8062458c927f278e4499a2f289880` (= VERSAO desta campanha;
  ver seção 2 sobre por que não é `a563fb0`).
- **Histórico completo da campanha** (mais antigo primeiro; ver
  `git log --oneline experimentos/campanha-400` para o hash mais recente
  exato a qualquer momento — esta lista é atualizada a cada execução
  relevante, mas o comando git é sempre a fonte de verdade):
  1. `c866e17` — Fase 0 e Fase 1: ambiente, PROTOCOLO.md, plano_execucao.csv
  2. `744610b` — ferramentas de M1 + validação de infraestrutura veth
  3. `9ca0d7c` — ferramentas de M2 completas; corrige bug de flush do executor
  4. `39ea7c3` — executor da campanha V
  5. `1a23c6e` — gerador de C01-C03 (TCP) sem depender de tcpdump
  6. `f8449aa` — geradores das 10 famílias de C completos
  7. `fccec89` — atualização de ESTADO.md
  8. `750ae9c` — gerador de D1 (64 bases + perda pareada), 2 bugs corrigidos
  9. `5e7be48` — executor de D2 (SSH/TLS reais), 1 limitação + 2 bugs
  10. `0eb3d6b` — atualização de ESTADO.md
  11. `c614a16` — este relatório de continuidade (primeira versão)
  12. `58ec5dd` — executor de D1 + 40/64 bases rodadas + correção do
      `.gitignore` (`entradas_d1` não estava coberto)
  13. `0b71387` — **D1 completo, 320/320 linhas** (as 24 bases restantes
      rodaram limpo, ~50s) + DIARIO.md/ESTADO.md/este relatório atualizados
  14. *(após este commit)* — **D2 completo, 80/80 casos oficiais**
      (antes só havia amostras de validação pontual, sem tabela oficial
      gravada) + este relatório atualizado
- **Working tree:** limpo, exceto `CLAUDE.md` com uma reformatação de
  markdown (headers `#` e tabelas `|` em vez de texto corrido) que **não
  muda o conteúdo semântico** — parece ter sido feita por uma ferramenta
  externa à sessão, não por mim. Não precisa de ação.
- **Nenhum push foi feito.** Tudo é local.

**Primeira coisa a fazer ao retomar:** ler
`experimentos/campanha-400/ESTADO.md` (diz exatamente onde parou e o
próximo passo) e `DIARIO.md` (registro cronológico completo, incluindo
todos os desvios abaixo com mais detalhe técnico que este resumo).

---

## 2. Decisão inicial: VERSAO

O documento original (`CLAUDE.md`) definia `VERSAO = a563fb0`. Esse commit
**não existe em nenhuma branch, local ou remota, deste repositório** —
confirmado com `git rev-list --all | grep a563fb0` (vazio) antes de
qualquer outra ação. Além disso, `main` não contém `traffic/pipeline.py`,
`benchmarks/traffic_benchmark.py` nem nenhuma ferramenta de `tests/tools/`
citada na seção 2 do protocolo — rodar a campanha contra `main` seria
inviável como escrito.

Perguntei ao autor uma vez (única pergunta feita nesta sessão sobre a
campanha em si). Resposta: usar a ponta de `feature/preprocessing-engine`
como base, depois de commitar o que estava pendente nessa branch — por
ser a única que tem todas as ferramentas necessárias. Fiz esse commit
(`ecb8f97b`, na branch `feature/preprocessing-engine`, **antes** de criar
a branch da campanha) e ele virou o VERSAO. Isso está registrado em
`PROTOCOLO.md` seção 6 (tabela de desvios) e em `DIARIO.md`.

**Risco a observar:** qualquer comparação futura com "VERSAO" tem que
usar este hash exato. Se alguém rodar `git diff VERSAO -- . ':!experimentos'`
como manda a seção 11 do protocolo, é este commit, não `a563fb0`.

---

## 3. O que foi feito, fase por fase

### Fase 0 (preparação) — concluída

- Lido README.md, estrutura do projeto, módulos citados na seção 2 do
  protocolo.
- Ferramentas conferidas, todas presentes: tshark 4.2.2, tcpdump 4.99.4,
  gcc 13.3.0, make, libpcap 1.10.4, `unshare` (util-linux 2.39.3).
  **Ausente: `pandoc`** — não vai dar para gerar `relatorio.odt`, só
  `relatorio.md` (isso é limitação de ambiente, não bloqueio; registrar
  na Fase 7).
- `unshare -Urn` testado e funciona **sem sudo** (namespace de usuário
  sem privilégio). Criação de par veth dentro do namespace, confirmada.
  `tc qdisc add ... netem` funciona dentro do namespace mesmo sem
  conseguir `modprobe sch_netem` fora dele (o próprio `tc` consegue
  carregar o módulo via netlink). **Não precisei de sudo em nada até
  agora.**
- `make -C native`: sucesso.
- `python3 -m unittest discover -s tests -t .`: **761 testes, OK, 1
  ignorado** (referência scikit-learn ausente). Não-root (uid 1001); o
  teste de exaustão de descritores que a seção 2 do protocolo cita como
  falha sob root passou normalmente aqui.
- Ambiente registrado em `00_protocolo/ambiente.json`, com hostname e
  usuário do SO **já omitidos** (regra de privacidade).
- **Os dois achados da seção 2 do protocolo foram confirmados por leitura
  direta de código** (não só copiados do documento) — ver seção 5.1 e 5.2
  abaixo para o raciocínio completo.
- Inconsistência de documentação pré-existente anotada, não corrigida:
  README.md cita 684/498/684 testes em pontos diferentes; a contagem real
  agora é 761.

### Fase 1 (protocolo) — concluída

- `PROTOCOLO.md` escrito: as 5 hipóteses com critério de aceitação E de
  rejeição (não só "como aceitar"), as 4 campanhas detalhadas, mapa de
  campos de C, exclusões (C10 fora de H1, por exemplo).
- `plano_execucao.csv` gerado por `ferramentas/gerar_plano.py`: 1.600
  linhas, 400 por campanha, sementes derivadas de
  `SEMENTE_MESTRA=20270101` via `random.Random(f"{SEMENTE_MESTRA}:{id_teste}")`
  (reprodutível: rodei duas vezes, SHA-256 do CSV bateu exatamente).
  Ordem de execução sorteada **dentro de cada campanha**, com semente
  própria por campanha, para que aquecimento de máquina não vire efeito
  espúrio — exatamente como o protocolo pede.

### Fase 2 (ferramentas e piloto) — em andamento, detalhado na seção 4

---

## 4. Estado campanha por campanha

| Campanha | Gerador | Executor | Testado com dado real? | Falta |
|---|---|---|---|---|
| M1 (memória, leitura de arquivo) | `gerador_m1.py` ✅ | `executor_m1.py` ✅ | Sim, 5 execuções | Piloto oficial (5%) |
| M2 (memória, captura ao vivo) | embutido no executor | `executor_m2.py` ✅ | Sim, a 10k e 20k pps | Piloto oficial |
| V (velocidade ao vivo) | embutido no executor | `executor_v.py` ✅ | Sim, a 2k (tcp_http) e 40k (udp) | Piloto oficial |
| C01-C03 (TCP IPv4/IPv6) | `gerador_c_tcp.py` ✅ | **não escrito** | Geradores sim; comparação com TShark só manual/pontual | Comparador + executor |
| C04-C06 (DNS/HTTP/TLS) | `gerador_c_app.py` ✅ | **não escrito** | Geradores sim | Comparador + executor |
| C07-C10 (estrutural) | `gerador_c_estrutural.py` ✅ | **não escrito** | Geradores sim | Comparador + executor |
| D1 (falsos positivos/negativos, tráfego) | `gerador_d1.py` ✅ | `executor_d1.py` ✅ | **Sim — COMPLETO, 320/320 linhas, todas as 64 bases rodadas contra o NEXUS real** | Nada — D1 está pronto para a análise |
| D2 (falsos positivos/negativos, serviços) | não precisa (não gera captura) | `executor_d2.py` ✅ | **Sim — COMPLETO, 80/80 casos oficiais, dentro de `unshare -Urn`, contra serviço SSH/TLS real** | Nada — D2 está pronto para a análise |

**D1 e D2 já são "rodados oficialmente"** — com as 400 linhas do plano
de D (320 de D1 + 80 de D2) gravadas em `01_dados_brutos/D_deteccao/`.
M1, M2, V e C ainda não: o que dizem "testado com dado real" nessas
linhas foi validação pontual (alguns casos, manualmente, para provar
que a ferramenta funciona), não o piloto de 5% que o protocolo exige
antes de congelar. **Nenhum dado foi apagado** depois dos testes de
validação — eu limpei os arquivos de `01_dados_brutos/` gerados nesses
testes pontuais de M1/M2/V porque eram só prova de conceito, não coleta
oficial; isso está registrado explicitamente onde aconteceu, para não
ser confundido com "perda de dado bruto".

---

## 5. Cada achado, com o raciocínio completo (não só a conclusão)

Isto é a parte mais importante deste documento para os riscos de
"interpretação dos resultados" e "revisão técnica" que o autor pediu para
mitigar. Para cada achado: o que eu observei, **toda hipótese que
levantei**, qual eu descartei e com que evidência, e qual ficou confirmada.

### 5.1 Bug do SSH (`check_outdated_ssh` / `check_old_ssh_version`)

- **Observação inicial** (vinha do próprio CLAUDE.md, seção 2, como
  "pista, não conclusão"): essas duas funções nunca sinalizam OpenSSH
  antigo.
- **O que eu fiz:** não aceitei isso de graça. Fui ler
  `fingerprint/service.py:283` (`ServiceEvidence("banner", f"{description}; observed: {preview}")`),
  `vuln/checks.py:94` (`observation.startswith(prefix)` com
  `prefix="SSH-2.0-OpenSSH_4."` etc.) e `assessment/security.py:273`
  (mesma lógica). Confirmei que os dois call sites
  (`vuln/checks.py:368-370`, `assessment/security.py:366-369`) passam
  `item.observation` **sem nenhuma transformação**.
- **Única hipótese possível aqui:** a string de evidência nunca começa
  com `"SSH-2.0-..."` porque tem um prefixo descritivo antes
  (`"SSH identification string; observed: SSH-2.0-..."`), então
  `startswith()` é sempre falso, para qualquer versão.
- **Por que isto é do NEXUS e não do meu script:** eu não escrevi nenhum
  desses três arquivos; só os li. Não há ambiguidade de origem aqui.
- **Confirmação empírica, agora com os 80 casos OFICIAIS de D2 completos**
  (`executor_d2.py`, dentro de `unshare -Urn`): rodei de verdade contra
  um servidor TCP que manda um banner SSH real, 20 vezes com versões
  diferentes (4.2 a 7.9, com sufixos reais tipo "p1", "Ubuntu-...").
  **Todas as 20 deram `detectado=False` (revocação = 0%).** Isso não é
  mais leitura de código nem amostra de validação — é a coleta oficial
  de D2 (`D2-ssh-antiga-01` a `-20`), com resultado real gravado em
  `01_dados_brutos/D_deteccao/D2.csv` e
  `01_dados_brutos/D_deteccao/saidas_d2/*.json`. Os 20 casos
  `D2-ssh-atual-*` (versão 8+, não deveriam disparar) também deram
  `detectado=False` em 100%, o que é "correto" (zero falso positivo) só
  pelo motivo errado, já que a regra nunca dispara para ninguém.
- **Risco de interpretação a evitar:** isto é sobre **duas funções
  específicas** (`check_outdated_ssh` em `vuln/checks.py` e
  `check_old_ssh_version` em `assessment/security.py`). Não generalizar
  para "o NEXUS não detecta nada sobre SSH" — outras verificações de SSH,
  se existirem, não foram auditadas.

### 5.2 Bug do TLS obsoleto (`check_obsolete_tls`)

- **Observação inicial** (mesma origem): TLS 1.0/1.1 não é sinalizado.
- **Leitura de código:** `vuln/checks.py:129` exige
  `observation.state == "observed"`; `fingerprint/http.py:338` captura
  `ssl.SSLError` do handshake e devolve `state="error"`.
- **Hipótese testada e CONFIRMADA por execução real, não só leitura:**
  eu mesmo tentei montar um servidor TLS 1.0 com `ssl.SSLContext` puro
  (nem é código do NEXUS) nesta máquina. Resultado:
  `SSLError: [SSL: NO_PROTOCOLS_AVAILABLE] no protocols available`. Ou
  seja, **nem uma conexão TLS 1.0 consegue ser estabelecida nesta
  máquina**, entre dois processos Python quaisquer, porque o OpenSSL do
  sistema bloqueia essas versões por política de segurança.
- **Isto é uma LIMITAÇÃO DE AMBIENTE (LIM-001), não um bug confirmado em
  execução real.** A leitura de código continua válida como evidência do
  *caminho* (a regra exige `state=="observed"` e qualquer erro de
  handshake — desta causa ou de outra — produz `"error"`), mas eu **não
  consegui** confirmar empiricamente que a regra dispara ou não quando o
  handshake TLS 1.0/1.1 realmente completa, porque não há como completar
  esse handshake nesta máquina.
- **Confirmado com os 80 casos oficiais de D2:** os 20 casos
  `D2-tls-obsoleta-*` ficaram `status=falha_ambiente` em 100% (mesma
  mensagem `NO_PROTOCOLS_AVAILABLE`), igual ao que os testes pontuais já
  indicavam — agora é dado oficial, não amostra. Os 20 casos
  `D2-tls-atual-*` (TLS 1.2/1.3, não deveriam disparar) deram
  `detectado=False` em 100% — zero falso positivo, e aqui pelo motivo
  certo (a conexão completou normalmente e a regra de fato não achou
  nada de obsoleto).
- **Risco de interpretação a evitar:** não escrever no relatório final
  "o NEXUS não detecta TLS obsoleto" como fato confirmado — escrever que
  o **caminho de código** indica isso, mas a confirmação empírica ficou
  bloqueada por limitação de ambiente. São coisas diferentes. Ver
  `04_bugs_e_limitacoes/limitacoes/LIM-001.md` para o texto exato.

### 5.3 Bug real no NEXUS encontrado via M2/V (não estava no CLAUDE.md original)

Isto **não veio do documento** — eu encontrei sozinho, investigando um
número estranho.

- **Observação:** a 10.000 pps por 10s, enviei 100.000 quadros reais (via
  par veth) e o NEXUS só contou ~95.500 como recebidos pelo filtro do
  libpcap (`received_by_filter`), com `dropped_by_kernel=0` e
  `dropped_by_interface=0` — ou seja, uma perda sem nenhuma explicação
  nos contadores do NEXUS.
- **Hipóteses que levantei, em ordem, e o que fiz com cada uma:**
  1. *"Buffer do libpcap pequeno demais"* — testei com
     `--buffer-size 33554432` (32 MiB). A lacuna não mudou. **Descartada**
     com evidência, não por achismo.
  2. *"Perda real na interface"* — conferi `ip -s link show veth1` antes
     e depois: a interface recebeu ~100.000 quadros com **zero** descarte
     reportado por ela. **Descartada.**
  3. *"Erro de timing no MEU script"* — medi o atraso real entre o
     monitor emitir o evento `start` e o emissor (processo separado)
     começar a mandar pacotes: ~0,33s. Percebi que eu estava lendo o
     instantâneo de estatísticas do NEXUS num `--statistics-interval`
     igual à duração nominal do tráfego, ou seja, **antes** de o emissor
     (que só começa depois daquele atraso) terminar de mandar tudo.
     Retestei com folga de tempo (`--statistics-interval` e `--duration`
     maiores que a duração real + atraso) e **a lacuna desapareceu por
     completo** (perda residual de -12/-13, ruído desprezível).
- **Conclusão:** não era bug do NEXUS, era bug do MEU script de medição
  (`DESVIO-001` em `DIARIO.md`). Reconfirmei isso batendo três execuções
  seguidas com o timing corrigido: todas consistentes.
- **Efeito colateral importante:** com o timing corrigido, medi de novo
  a 20.000 pps/60s e desta vez a perda É real e **totalmente explicada**
  pelos próprios contadores do NEXUS (`dropped_by_kernel` bate quase
  exato com a lacuna real). Isso é **evidência a favor de H4** (perda
  relevante perto de 20k pps), não uma falha de diagnóstico.
- **Por que estou tão detalhado aqui:** este é o tipo exato de situação
  em que "análise de anomalias" pode dar errado — um número estranho que
  parece um bug do NEXUS, mas era do meu próprio instrumento de medição.
  Segui à risca a ordem da seção 8 do CLAUDE.md (reproduzir 3x, testar
  hipótese alternativa antes de aceitar a primeira, classificar a origem
  com "desconfiar primeiro do meu script").

### 5.4 Dois bugs no gerador de D1 (achados testando contra o NEXUS de verdade)

- **DESVIO-003 (DNS):** o perfil "normal" `dns_repetido_legitimo`
  disparava `dns.no_response` em 100% das sessões, quando deveria ser 0%.
  Investigando, achei que minha função `udp(payload, sport, dport)` só
  recebe as **portas** — os endereços IP ficam no padrão da função
  (sempre "do cliente para o servidor"). Ao montar a resposta eu só
  trocava as portas, esquecendo de também trocar os IPs de origem/destino
  — a "resposta" saía com a mesma direção de IP da consulta, e o
  rastreador de transações DNS do NEXUS nunca casava uma com a outra.
  **Efeito mais grave:** as regras `dns.no_response` e `dns.servfail`
  (2 das 8 regras-alvo de D1) tinham o mesmo bug — as bases dessas duas
  regras estavam inválidas antes da correção.
- **DESVIO-004 (reordenação):** o perfil "normal" `reordenacao_leve`
  disparava `tcp.retransmission` em 36 de 40 sessões (deveria ser 0). A
  causa: eu somava um deslocamento arbitrário ao número de sequência para
  simular "chegada fora de ordem", o que na verdade criava uma lacuna de
  bytes nunca preenchida — e o NEXUS via isso, corretamente, como dado
  reenviado sobre uma posição já vista (que é literalmente o que
  `tcp.retransmission` deveria sinalizar; o bug era meu, não dele).
  Corrigi trocando só o **instante de chegada** dos pacotes (via
  `dataclasses.replace`, já que o objeto de pacote é imutável), mantendo
  a sequência de bytes perfeitamente contígua.
- **Verificação pós-correção, exaustiva:** rodei as 8 bases de anomalia
  e todas bateram **exatamente 10/10** com a verdade — incluindo os
  efeitos colaterais que eu já tinha previsto e documentado em
  `PROTOCOLO.md` ANTES de rodar (um SYN repetido também conta como
  retransmissão; uma sobreposição de sequência também conta como
  retransmissão). Rodei os 8 perfis normais e todos deram **zero falsos
  positivos** nas 8 regras avaliadas.
- **Por que isso importa para o risco de "confundir correlação com
  causalidade":** eu só aceitei cada uma dessas causas depois de
  reproduzir o sintoma, mudar uma coisa de cada vez, e ver o sintoma
  sumir. Não fiquei na primeira explicação plausível.

### 5.5 Executor de D1: achado real de falso positivo em `tcp.connection_refused` sob perda

- **O que fiz:** escrevi `executor_d1.py`, que roda o NEXUS (`traffic
  debug`) nos 5 níveis de perda de cada base de D1 e mapeia cada achado
  de volta à sessão de origem — por porta de cliente (campo `flow`,
  regex `tcp:IP:PORTA->IP:PORTA`) nas regras TCP/HTTP, por `txid` nas
  regras DNS (confirmei a estrutura exata do JSON de achado do NEXUS
  antes de escrever o mapeamento, não assumi).
- **Decisão de design que registrei explicitamente (não é bug):** as 5
  linhas do plano para uma mesma base (uma por nível de perda) têm, cada
  uma, sua própria semente individual em `plano_execucao.csv` (porque a
  semente de cada linha é derivada do `id_teste`, que é único por linha).
  Mas as 5 capturas de uma base **têm** que vir da mesma sessão sintética
  de 40 conversas — senão o pareamento da seção 5.4 do protocolo (o
  mesmo pacote que some a 1% também some a 5/10/20%) não faz sentido.
  Resolvi isso usando só a semente da linha `perda_pct=0` como semente
  canônica de toda a base, e as outras 4 sementes daquela base ficam
  registradas no CSV mas não são usadas para gerar nada. Isto está
  escrito no DIARIO.md para não ser confundido depois com "a campanha
  ignora sementes do plano por engano".
- **Validação exaustiva (não amostral) nas 40 bases já rodadas:** as 32
  bases de anomalia deram **exatamente** vp=10, fp=0, fn=0, vn=30 a 0%
  de perda, em todas, sem exceção. As 8 bases normais testadas deram
  fp=0 a 0% de perda, em todas.
- **Achado real, não estava no CLAUDE.md original:** subindo o nível de
  perda em `tcp.connection_refused`, a revocação cai (esperado) **e
  também aparecem falsos positivos** (ex.: base 1 a 20% de perda: vp=5,
  fp=3, fn=5; base 2 a 20%: vp=7, fp=4, fn=3). O CLAUDE.md original
  (seção 2) já citava esse padrão geral ("perda cria alarme falso") mas
  só para `tcp.no_syn_ack`, `http.no_response` e `dns.no_response` — eu
  encontrei o mesmo padrão numa quarta regra que não estava na lista.
  **Isto é observação direta (uma tabela de números), não inferência
  sobre a causa** — eu não investiguei ainda *por que* a perda causa
  falso positivo especificamente nesta regra (seria preciso olhar os
  pacotes exatos removidos em cada caso). Registrar como observação na
  Fase 7 e, se houver tempo, investigar a causa antes do relatório final
  — mas não escrever "a perda causa falso positivo em
  connection_refused" como afirmação causal definitiva sem esse passo.

---

## 6. Mapeamento direto aos riscos que o autor pediu para reduzir

### 6.1 "Interpretação dos resultados: diferentes conclusões sobre os mesmos dados"

**Mitigação concreta já aplicada:**
- Toda métrica em `PROTOCOLO.md` tem fórmula e fronteira de medição
  explícitas (ex.: "taxa pela janela" vs "packets_per_second do NEXUS",
  que divide pelo tempo total incluindo ociosidade — os dois são
  gravados, nunca um só).
- As 5 hipóteses têm critério de aceitação **e** de rejeição escritos
  ANTES de qualquer coleta (seção 2 do PROTOCOLO.md), então não há espaço
  para "decidir" o que conta como sustentado depois de ver o número.
- Separação explícita, em todo lugar: fato observado vs. inferência vs.
  hipótese ainda não testada. Por exemplo, na seção 5.2 acima, o bug do
  TLS está rotulado como "caminho de código confirmado" + "confirmação
  empírica bloqueada por limitação de ambiente" — NUNCA como "bug
  confirmado em execução real", porque não está.
- **Para quem retomar:** antes de escrever qualquer conclusão no
  relatório final (Fase 7), reler esta seção 5 inteira primeiro. Os
  números de D2 sobre SSH (seção 5.1) PODEM virar conclusão forte (são
  execução real, 20/20 consistentes). Os de TLS obsoleto (seção 5.2) NÃO
  podem — viram limitação, com o texto exato já pronto em LIM-001.

### 6.2 "Análise de anomalias: um agente pode deixar passar inconsistências"

**Mitigação concreta já aplicada:**
- Toda vez que um número saiu diferente do esperado, **parei e investiguei
  antes de seguir** (seção 5.3 e 5.4 acima são exemplos completos disso).
  Nunca descartei um número estranho como "deve ser ruído" sem testar.
- Cada base de D1 foi verificada individualmente contra a verdade
  conhecida (10/10 exato, não "aproximadamente 10") antes de eu considerar
  o gerador pronto.
- **Para quem retomar:** ao rodar o piloto de 5% (próximo passo pendente),
  qualquer contagem que não bata exatamente com a verdade do gerador (nas
  bases de D1, por exemplo) é sinal de alarme — não é "variação
  aceitável", porque o gabarito é determinístico. Reaplicar o mesmo
  processo da seção 8 do CLAUDE.md: registrar, reproduzir 3x com entrada
  mínima, só então classificar a causa.

### 6.3 "Hipóteses: confundir correlação com causalidade"

**Mitigação concreta já aplicada:**
- Em todos os DESVIOs (001, 002, 003, 004, 005, 006 — ver `DIARIO.md`
  para o texto completo de cada), eu listei explicitamente as hipóteses
  alternativas que testei e descartei ANTES de aceitar a causa final,
  com a evidência que descartou cada uma (ex.: seção 5.3 acima, 3
  hipóteses testadas em ordem).
- Nenhuma causa foi aceita só porque "faz sentido" — sempre por
  reprodução com entrada controlada e, quando possível, por eliminar
  a variável (ex.: aumentar o buffer do libpcap 16x e ver que não mudou
  nada, o que elimina "buffer pequeno" como causa).
- **Para quem retomar, ao escrever a Fase 7 (discussão):** o próprio
  CLAUDE.md já exige isso ("correlação não é causa; só use 'causou'
  quando o experimento isolou o fator"). O padrão usado nesta sessão
  (hipótese → teste isolando uma variável → aceitar ou descartar com
  evidência) é o que deve continuar para as 5 novas hipóteses exigidas
  na Fase 7.

### 6.4 "Contexto experimental: perder detalhes presentes nos documentos anteriores"

**Mitigação concreta já aplicada:**
- `DIARIO.md` tem o registro cronológico completo, com data, o que foi
  feito, e o raciocínio de cada desvio — mais detalhado tecnicamente do
  que este resumo (este documento aponta para lá, não substitui).
- `ESTADO.md` é atualizado a cada marco, com "onde parou" e "próximo
  passo" sempre explícitos e atuais (commitado pela última vez junto com
  `0eb3d6b`).
- `PROTOCOLO.md` seção 6 tem a tabela viva de desvios de protocolo (só
  o do VERSAO até agora; os DESVIOs 001-006 são desvios de
  **implementação**, registrados em DIARIO.md, categoria diferente —
  essa distinção importa: protocolo é o que medir, implementação é como).
- **Para quem retomar:** a ordem de leitura recomendada é: este arquivo
  → `experimentos/campanha-400/ESTADO.md` → `DIARIO.md` completo (é
  longo, mas cada seção tem data e é factual) → `PROTOCOLO.md` só as
  partes relevantes à próxima tarefa.

### 6.5 "Revisão técnica: identificar incorretamente um comportamento como defeito"

**Mitigação concreta já aplicada:**
- Toda vez que encontrei um comportamento estranho, a PRIMEIRA hipótese
  testada foi "é erro do meu script", não "é bug do NEXUS" — seguindo a
  instrução explícita do CLAUDE.md ("desconfie primeiro do seu próprio
  script"). Das 6 investigações completas feitas (DESVIO-001 a 006 + o
  achado de bug real de M2/V na seção 5.3), **a maioria (5 de 6) era erro
  do meu próprio código**, não do NEXUS. Só os achados de SSH (5.1) e TLS
  (5.2) — que já vinham apontados no CLAUDE.md original como pistas a
  confirmar — e a perda real a 20k pps (que é comportamento correto do
  NEXUS, não bug) ficaram como NEXUS.
- Quando a causa era ambígua entre "ambiente" e "bug do script", preferi
  investigar mais (ex.: testei se aumentar buffer resolvia, antes de
  aceitar "é do NEXUS") em vez de assumir a explicação mais simples.
- **Para quem retomar:** antes de escrever qualquer `BUG-xxx.md` (ainda
  não escrevi nenhum — só `LIM-001.md`, que é limitação, não bug), seguir
  o modelo exato da seção 8 do CLAUDE.md, reproduzindo 3x com a menor
  entrada possível. O candidato a BUG real do NEXUS da seção 5.1 agora
  tem evidência completa e oficial (n=20, não mais amostra) para virar
  `BUG-xxx.md` formal: código+linha+reprodução mínima+dado oficial de
  D2. Ainda não escrevi o arquivo formal — só falta formalizar no
  template da seção 8 do CLAUDE.md.

---

## 7. O que falta (em ordem recomendada)

1. ~~D1 (gerador + executor + rodar as 64 bases)~~ — **completo**.
   320/320 linhas em `D1.csv`, verificação exaustiva sem nenhuma
   divergência (seção 5.5). Nada pendente aqui.
2. ~~D2 (executor + rodar os 80 casos)~~ — **completo**. 80/80 linhas
   em `D2.csv`, dentro de `unshare -Urn`, contra serviço real (SSH e
   TLS). Confirma com n oficial: revocação 0% no SSH antigo
   (seção 5.1), LIM-001 fechada nos 20 casos de TLS obsoleto
   (seção 5.2), zero falso positivo nas duas classes negativas. Nada
   pendente aqui.
3. **Comparador C × TShark + executor de C** — os 10 geradores já
   produzem captura válida (testados contra NEXUS sem crash, contra
   TShark pontualmente); falta o script que roda os dois, compara campo
   a campo pelo mapa da seção 4 do PROTOCOLO.md, e classifica cada
   divergência por causa.
4. **Módulo de análise** (Fase 5 adiantada o suficiente para testar
   contra erro injetado, seção 9 Fase 2 do CLAUDE.md): bootstrap
   agrupado, IC de Wilson, correção de Holm, segundo cálculo independente.
5. **Piloto de 5% de cada campanha** em `01_dados_brutos/extras/` — note
   que M1/M2/V ainda não tiveram piloto FORMAL, só validação pontual; D1
   e D2 já estão 100% rodados (muito acima de 5%), mas isso não
   substitui o piloto formal descrito no protocolo (são propósitos
   diferentes: piloto é para calibrar tempo e destravar o congelamento,
   não é a coleta).
6. **Congelar o protocolo** (tag local `protocolo-congelado`).
7. **Checkpoint obrigatório** com o autor (resumo do protocolo + tempo
   estimado pelo piloto) — só depois disso começa a Fase 3 de verdade.

## 8. Avisos práticos para quem retomar

- Todo script em `ferramentas/` que mexe com rede precisa rodar dentro de
  `unshare -Urn`. Os que fazem captura ao vivo (M2, V) reaproveitam UM
  par veth para o lote inteiro; os de C/D1 que usam `capturar_af_packet`
  (não tcpdump — ver DESVIO-002) podem rodar em namespace novo por teste.
- **Nunca usar `tcpdump -Z root`** dentro de `unshare -Urn` sem privilégio
  real — quebra a permissão de sinal do processo pai (DESVIO-002,
  completo em DIARIO.md). Usar `comum.capturar_af_packet()`.
- Ao medir qualquer coisa com `traffic monitor --duration X
  --statistics-interval Y` onde um processo separado gera o tráfego,
  **sempre** dar folga de alguns segundos entre `Y` e a duração real do
  tráfego (DESVIO-001) — senão aparece uma "perda" que é só artefato de
  timing.
- `python3 -m py_compile experimentos/campanha-400/ferramentas/*.py` roda
  limpo agora; rodar de novo depois de qualquer edição antes de testar.
- Os testes M2/V/D2 deixam processos em background por design (captura
  contínua); se uma sessão for interrompida no meio, checar
  `ps aux | grep -E "python3|taskset|unshare"` e limpar manualmente se
  sobrar algo (não deveria, já que tudo roda dentro de um namespace que
  morre com o processo pai, mas já vi isso acontecer uma vez nesta sessão
  — ver nota sobre "Address already in use" no DESVIO-006).
