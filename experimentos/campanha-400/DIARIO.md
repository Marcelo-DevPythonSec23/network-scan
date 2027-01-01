# Diário da campanha

Registro cronológico: decisões, problemas, desvios. Mais recente por último.

## 2027-01-01 — Fase 0

- Lido README.md, seções de arquitetura e testes; `docs/TRAFFIC_ANALYSIS.md`.
- Ferramentas conferidas: tshark 4.2.2, tcpdump 4.99.4, gcc 13.3.0, make,
  libpcap 1.10.4, unshare (util-linux 2.39.3) — todas presentes.
  **pandoc ausente**: `relatorio.odt` não será gerado, só `relatorio.md`
  (limitação de ambiente, seção 8 do CLAUDE.md, não bloqueio).
- `unshare -Urn` testado sem privilégio elevado: funciona
  (`unprivileged_userns_clone=1`). Criação de par veth dentro do namespace
  confirmada. `tc qdisc add ... netem` funciona dentro do namespace mesmo
  sem conseguir `modprobe sch_netem` fora dele — o kernel autocarrega o
  módulo via o próprio `tc`. Sem necessidade de sudo para nada até agora.
- `make -C native`: sucesso.
- `python3 -m unittest discover -s tests -t .`: 761 testes, OK, 1 ignorado.
  Não-root (uid 1001); o teste de exaustão de descritores citado na seção 2
  do CLAUDE.md como falha sob root passou normalmente.
- Confirmado por leitura direta de código (não só copiado do CLAUDE.md):
  - Bug SSH: `fingerprint/service.py:283` monta evidência como
    `"{description}; observed: {preview}"`; `vuln/checks.py:94` e
    `assessment/security.py:273` testam `startswith("SSH-2.0-OpenSSH_...")`
    — nunca bate. Call sites (`vuln/checks.py:368-370`,
    `assessment/security.py:366-369`) não fazem nenhuma transformação.
  - Bug TLS: `vuln/checks.py:129` exige `state == "observed"`;
    `fingerprint/http.py:338` devolve `state="error"` em `ssl.SSLError`.
    Precisa confirmação empírica em D2 se o OpenSSL local recusa TLS
    1.0/1.1 (provável, mas não testado ainda).
- Ambiente registrado em `00_protocolo/ambiente.json`, com hostname e
  usuário do sistema operacional omitidos por regra de privacidade.
- **DESVIO DE VERSAO** (ver PROTOCOLO.md seção 6): `a563fb0` não existe em
  nenhuma branch. Perguntado ao autor; resposta: usar a ponta de
  `feature/preprocessing-engine` após commit de congelamento, por ser a
  única branch com todas as ferramentas da seção 2. Commit resultante:
  `ecb8f97b3fc8062458c927f278e4499a2f289880`. Branch da campanha criada:
  `experimentos/campanha-400`, a partir desse commit.
- Inconsistência de documentação pré-existente registrada (não corrigida):
  README.md cita 684 testes no badge, 498 testes na linha 44, 684 na linha
  1304; contagem real medida agora é 761.

## 2027-01-01 — Fase 1

- `PROTOCOLO.md` escrito: hipóteses H1–H5 com critério de aceitação e
  rejeição, as 4 campanhas detalhadas, mapa de campos de C, exclusões.
- `ferramentas/gerar_plano.py` escrito e rodado: gera
  `00_protocolo/plano_execucao.csv` com as 1.600 linhas, determinístico
  (hash SHA-256 idêntico em duas execuções), 400 por campanha, ordem de
  execução sorteada dentro de cada campanha com semente própria.

## 2027-01-01 — Fase 2 (em andamento)

- `ferramentas/comum.py`, `amostrador_rss.py` (amostragem externa via
  `/proc/PID/statm`, já que `max_rss_kib` do NEXUS nunca diminui),
  `gerador_m1.py` (reaproveita `_connection`/`_interleave` de
  `benchmarks/traffic_benchmark.py`, parametrizado por tamanho) e
  `executor_m1.py` escritos e testados com 5 execuções reais (não piloto
  oficial, só fumaça): tempos de 1,3 s a 26,4 s por teste, RSS de pico
  coerente com o tamanho (ex.: ~832 MB para 200 mil pacotes em `um_fluxo`
  com `traffic debug`, que carrega tudo). Tabela e saídas apagadas depois
  (eram só teste de fumaça, não dado da campanha).
- **Validação de infraestrutura para M2/V**: testado envio real via par
  veth dentro de `unshare -Urn` (sem sudo). Primeiro teste, sem dreno
  concorrente do lado receptor, mostrou perda artificial grande (60 mil
  enviados a 20 mil pps, só 8.739 recebidos) — mas era **efeito do método
  de teste** (buffer do socket de recepção estourando por falta de leitura
  durante o envio), não do veth em si. Com dreno em thread separada
  (exatamente como o `traffic monitor` real opera, com captura em thread
  própria), os 60.009 quadros chegaram corretamente a 20.000 pps sem perda.
  Confirma que o par veth é confiável para M2/V nas taxas do protocolo
  (até 40.000 pps), desde que o executor real também drene continuamente
  — o que o próprio NEXUS já faz.

### DESVIO-001: instantâneo de estatísticas tirado cedo demais (script de teste, não NEXUS)

- **Sintoma observado:** a 10.000 pps/10s, `received_by_filter` (contador do
  próprio libpcap) ficava ~4,5% abaixo de `enviados` (confirmado pelo
  emissor), com `dropped_by_kernel` e `dropped_by_interface` em **zero** —
  ou seja, uma perda sem explicação nos contadores do NEXUS.
- **Reprodução:** 3/3 execuções com a mesma condição reproduziram a lacuna
  de forma consistente (4332, 4462 e 4378 pacotes não contabilizados).
  `ip -s link show veth1` confirmou que a interface recebeu ~100.000
  quadros com **zero** descarte a esse nível — a lacuna não é perda física.
- **Hipóteses testadas e descartadas:**
  - Buffer do libpcap pequeno demais: testado `--buffer-size 33554432`
    (32 MiB); a lacuna não mudou (4394 pacotes, dentro do mesmo intervalo
    das rodadas sem o parâmetro). Descartada.
- **Causa real (confirmada):** o script de teste lia o ÚLTIMO evento
  `statistics` do monitor usando `--statistics-interval` igual à duração
  nominal do tráfego (`duracao`), mas o relógio desse intervalo começa a
  contar a partir do início da CAPTURA, não do início do envio — e há um
  atraso real (medido em ~0,33 s) entre o monitor emitir o evento `start` e
  o emissor (processo novo) de fato começar a mandar quadros. Ou seja, o
  instantâneo de estatísticas era tirado antes de o emissor terminar de
  enviar os últimos pacotes, subcontando o que ainda estava a caminho.
  Repetindo a mesma condição com `--statistics-interval` e `--duration`
  com folga suficiente (margem > atraso medido), a lacuna **desaparece por
  completo** (`perda_não_contabilizada` caiu para -12/-13, ruído
  desprezível, em duas rodadas).
- **Classificação:** origem = script de teste (meu), não NEXUS. Corrigido
  em `ferramentas/executor_m2.py` (folga de +5 s no `--statistics-interval`
  e +8 s no `--duration` em relação à duração nominal do tráfego).
- **Efeito colateral positivo:** com o timing corrigido, reconferi 20.000
  pps/30s e obtive um resultado limpo e totalmente contabilizado:
  600.000 enviados, 600.015 recebidos pelo filtro (libpcap),
  captured_packets=429.643, **dropped_by_kernel=170.372** — agora esse
  contador bate quase exatamente com a lacuna real
  (600.015 − 429.643 = 170.372). Ou seja: a 20.000 pps há perda real e
  substancial (~28%), e o NEXUS a contabiliza corretamente quando a
  medição em si está correta. Isso é evidência a favor de H4 (perda
  relevante perto de 20.000 pps), não uma falha de diagnóstico do NEXUS.
- Nenhum dado oficial da campanha foi afetado — este desvio foi pego
  durante a construção/teste das ferramentas da Fase 2, antes de qualquer
  coleta real de M2.

### DESVIO-002: `tests/tools/generate_tcp_captures.py` não roda dentro de `unshare -Urn` sem privilégio real

- **Sintoma:** `capture.terminate()` levanta `PermissionError: [Errno 13]
  Permission denied` ao tentar encerrar o `tcpdump -Z root` que o próprio
  script lançou, no mesmo namespace, como o mesmo usuário.
- **Reprodução:** isolada até o comando mínimo: dentro de
  `unshare -Urn`, `tcpdump -Z root -i lo -w x.pcap tcp &` seguido de
  `kill $PID` (do shell pai, mesmo uid) devolve "Permissão negada". Sem
  `-Z root`, o tcpdump tenta ceder privilégio ao usuário `nobody` e
  termina sozinho com "Couldn't change ownership of savefile" (o
  remapeamento de UID de um namespace de usuário sem privilégio não
  permite isso).
- **Causa:** `-Z root` faz o tcpdump chamar `setuid()` mesmo permanecendo
  com o mesmo UID (0 dentro do namespace); isso altera o estado de
  credenciais do processo de um jeito que quebra a checagem de permissão
  de sinal do kernel para o processo pai, mesmo os dois reportando UID 0.
  É uma interação específica entre `tcpdump -Z` e namespace de usuário sem
  privilégio real — não é algo que o script em si fez de errado para o
  uso normal dele (presumivelmente testado com root de verdade).
- **Classificação:** ambiente (interação tcpdump × namespace de usuário
  sem privilégio), não é bug do NEXUS nem do script reaproveitado em si.
- **Decisão:** não modifiquei `tests/tools/generate_tcp_captures.py`
  (manteria a árvore do VERSAO intocada). Escrevi
  `ferramentas/gerador_c_tcp.py`, que reproduz a mesma lógica (TCP real do
  kernel em loopback, dentro do namespace isolado, degradado por
  `tc netem`, com SHA-256 dos bytes como verdade de campo) mas captura com
  um socket AF_PACKET direto (`comum.capturar_af_packet`, a mesma técnica
  já validada em M2/V), sem depender do `tcpdump`. Testado para C01/C02/C03;
  TShark confere exatamente os mesmos 160 quadros que o gerador reportou
  para C01, e o NEXUS identificou corretamente as 3 conexões da captura.

## 2027-01-01 — Fase 2, campanha C (geradores das 10 famílias)

- `gerador_c_app.py` (C04 DNS, C05 HTTP, C06 TLS): reaproveita as funções
  de baixo nível de `generate_app_captures.py` (`ask`, `dns_servers`,
  `http_traffic`, `certificate`, `tls_session`) via import, com
  `capturar_af_packet` em vez de `tcpdump` (mesmo motivo do DESVIO-002).
  Testado: NEXUS lê sem erro (`traffic app` retorna `dns`/`http`/`tls`);
  TShark confirma os códigos HTTP esperados (200, 201, 404, 503) batendo
  com as rotas conhecidas do gerador original.
- `gerador_c_estrutural.py` (C07 VLAN/ARP/ICMP/fragmentação, C08 PCAPNG
  multi-interface com resolução de nanossegundos, C09 truncamento por
  snaplen, C10 pacotes malformados): sintético, sem rede real — reaproveita
  `tests/tools/packets.py` (`ip`, `udp`) e `experiments/fixtures.py`
  (`arp_frame`, `icmp_frame`, `icmp6_frame`, `vlan`). C08 tem escritor de
  PCAPNG próprio (bloco IDB com a opção `if_tsresol=9`, ou seja, 10⁻⁹ s),
  já que o escritor existente em `experiments/fixtures.py` só usa
  resolução de microssegundos. Testado: TShark confirma a contagem de
  pacotes por interface em C08 batendo exatamente com a verdade do
  gerador (64/48 de 112); NEXUS lê C07/C09/C10 sem travar nem lançar
  exceção (`traffic debug`, código de saída 0, sem traceback no stderr).
- Os 10 geradores de C estão prontos. Falta: o comparador campo a campo
  com o TShark e o executor que rotula cada divergência por causa (NEXUS,
  TShark, convenção, gerador, inconclusiva).

## 2027-01-01 — Fase 2, campanha D1 (geradores de base + perda pareada)

`gerador_d1.py`: 8 regras-alvo (sessão positiva/negativa parametrizada por
número, reaproveitando as sequências de `experiments/faults.py`) e 8
perfis "normais" (que parecem anômalos mas não são), 40 sessões por base,
perda pareada nos 5 níveis (mesmo sorteio, 1% ⊂ 5% ⊂ 10% ⊂ 20%).

Dois bugs reais encontrados no meu próprio gerador ao testar contra o
NEXUS (nenhum no NEXUS):

### DESVIO-003: resposta DNS com IP de origem/destino trocados

- **Sintoma:** o perfil "normal" `dns_repetido_legitimo` disparava
  `dns.no_response` em 100% das sessões (deveria ser 0%, já que ele manda
  2 consultas abaixo do limiar de repetição e uma resposta de verdade).
- **Causa:** `udp(payload, sport, dport)` só recebe as PORTAS; os
  endereços IP ficam no valor padrão da função (`src=CLIENT, dst=SERVER`,
  ou seja, sempre "do cliente para o servidor"). Ao montar a resposta eu
  só troquei as portas (`udp(resposta, 53, porta_cliente)`), esquecendo de
  passar `src=SERVER, dst=CLIENT` — a resposta saía com o IP de origem do
  cliente e destino do servidor, igual à consulta, então o rastreador de
  transações DNS do NEXUS nunca casava consulta com resposta.
- **Efeito mais grave:** as regras `dns.no_response` e `dns.servfail` (2
  das 8 regras-alvo de D1) tinham exatamente o mesmo bug em
  `_sessao_dns()` — ou seja, as bases dessas duas regras estavam
  inválidas antes da correção, não só o perfil normal.
- **Correção:** passar `src=CLIENT, dst=SERVER` na consulta e
  `src=SERVER, dst=CLIENT` na resposta, explicitamente, nas três funções
  afetadas (`_sessao_dns`, `_sessao_dns_repetida`).
- **Verificação pós-correção:** `dns.no_response` e `dns.servfail` agora
  batem exatamente 10/10 com a verdade nas bases de anomalia; o perfil
  `dns_repetido_legitimo` não dispara mais nenhuma das 8 regras.

### DESVIO-004: "reordenação leve" criava uma lacuna de sequência, não uma reordenação

- **Sintoma:** o perfil "normal" `reordenacao_leve` disparava
  `tcp.retransmission` (uma das 8 regras-alvo) em 36 de 40 sessões —
  deveria ser 0, já que reordenação de rede sem perda não deveria parecer
  retransmissão.
- **Causa:** o código somava um deslocamento arbitrário ao número de
  sequência (`seq=talk.seq["c"] + 3`) para simular troca de ordem,
  deixando de reaproveitar o contador automático da classe
  `Conversation`. Isso criava uma lacuna de bytes nunca preenchida (o
  NEXUS via isso como dado reenviado cobrindo posições já vistas, não
  como reordenação).
- **Correção:** construir os três segmentos com o contador automático
  (sequência correta e contígua, sem lacuna) e só trocar o **instante**
  de chegada dos dois últimos segmentos (via `dataclasses.replace`, já
  que `PcapPacket` é imutável), nunca o byte nem o número de sequência —
  reordenação de rede de verdade não inventa nem omite dado.
- **Verificação pós-correção:** o perfil passa a disparar só
  `tcp.out_of_order` (fora da lista de 8 regras avaliadas) e
  `app.port_mismatch` (idem); `tcp.retransmission` não aparece mais.

Depois das duas correções, reconferi as 8 bases de anomalia (cada uma
bate exatamente 10/10 com a verdade, incluindo os efeitos colaterais já
previstos no protocolo: SYN repetido e sobreposição também contam como
retransmissão) e os 8 perfis normais (zero falsos positivos nas 8 regras
avaliadas, em todos).

## 2027-01-01 — Fase 2, campanha D2 (serviços SSH/TLS falsos)

`executor_d2.py`: 40 banners SSH (20 versões 4-7, 20 versões 8+, com
variações reais de sufixo) e 40 servidores TLS (20 em TLS 1.0/1.1, 20 em
TLS 1.2/1.3), avaliados com o `vuln` real do NEXUS contra serviço de
verdade — nenhuma resposta simulada.

**Resultado real já confirmado empiricamente** (20 de 20 casos SSH-antiga
testados): `detectado=False` em 100% dos casos, tanto nos 20 positivos
(deveriam disparar) quanto nos 20 negativos (corretamente não disparam,
mas por um motivo errado — a regra nunca dispara para ninguém). Revocação
= 0% para `check_outdated_ssh`/`check_old_ssh_version`. Confirma
empiricamente, com serviço real, o que a leitura de código da Fase 0 já
indicava (`fingerprint/service.py` vs `vuln/checks.py` e
`assessment/security.py`).

**LIM-001** (`04_bugs_e_limitacoes/limitacoes/LIM-001.md`): o OpenSSL
desta máquina não negocia TLS 1.0/1.1, nem como cliente nem como
servidor (`NO_PROTOCOLS_AVAILABLE`), mesmo fora do NEXUS. Os 20 casos
`D2-tls-obsoleta-*` ficam `status=falha_ambiente`, sem simular resposta.

Dois bugs no meu próprio executor, corrigidos:

### DESVIO-005: erro de versão TLS só aparecia dentro da thread do servidor, não era detectado

- **Sintoma:** `servidor_tls()` não levantava exceção nenhuma mesmo
  quando a versão TLS era impossível de negociar — o `try/except` em
  volta da chamada nunca disparava, e o teste era gravado como `status=ok`
  com zero conexões de verdade por trás.
- **Causa:** o erro de `wrap_socket()` só acontece dentro do laço de
  `accept()`, que roda em uma thread de fundo — por construção, uma
  exceção lá não se propaga para quem chamou `servidor_tls()`.
- **Correção:** adicionado um autoteste síncrono — logo depois de subir o
  servidor, o próprio `servidor_tls()` faz um handshake de cliente contra
  ele mesmo, com a mesma versão fixada, e deixa a exceção se propagar se
  falhar. Isso foi o que revelou o LIM-001 de forma confiável.

### DESVIO-006: porta não liberada a tempo entre testes sequenciais

- **Sintoma:** `OSError: [Errno 98] Address already in use` ao iniciar o
  servidor de banner SSH do teste seguinte.
- **Causa:** o executor não esperava (`join`) a thread do servidor do
  teste anterior terminar antes de seguir para o próximo — a thread
  continuava de pé por até 0.5s depois de `parar.set()` (o tempo do
  `socket.settimeout` no laço de `accept`).
- **Correção:** guardar a referência da thread e dar `join(timeout=2)`
  nela logo depois de `parar.set()`, antes de prosseguir.

## 2027-01-01 — Fase 2, executor de D1

`executor_d1.py`: para cada uma das 64 bases, gera os 5 níveis de perda
(`gerador_d1.gerar()`, usando a semente da linha `perda_pct=0` do plano
como semente canônica da base — as 5 linhas de perda da mesma base
compartilham a mesma semente, **não** a que `plano_execucao.csv` tem na
coluna `semente` de cada linha individualmente, que varia por
`id_teste`; isso é intencional, não um bug — ver nota abaixo), roda
`traffic debug` em cada arquivo, mapeia cada achado de volta à sessão de
origem (porta do cliente nas regras TCP/HTTP via o campo `flow`; `txid`
nas regras DNS) e classifica VP/FP/FN/VN por par (sessão, regra).

**Nota de design (registrar, não é desvio):** cada base tem 5 linhas no
plano (uma por nível de perda), cada uma com sua PRÓPRIA semente (coluna
`semente` de `plano_execucao.csv`, derivada do `id_teste`). Mas as 5
capturas de uma base têm de vir da MESMA sessão sintética de 40
conversas (só tirando quadros, nunca eram regenerado do zero) — senão o
pareamento da seção 5.4 do protocolo não faz sentido. Por isso o
executor usa só a semente da linha `perda_pct=0` como semente canônica
de toda a base, e ignora as sementes das outras 4 linhas daquela mesma
base. As 4 sementes "ignoradas" continuam gravadas em
`plano_execucao.csv` (não foi alterado) — só não são usadas para gerar
uma base nova cada uma.

**Testado com as 40 primeiras bases (32 de anomalia + 8 normais,
`keep_alive` e `meio_fechamento_legitimo`), 200 linhas de D1.csv:**

- **Todas as 32 bases de anomalia, a 0% de perda: vp=10, fp=0, fn=0,
  vn=30 — perfeito, sem exceção.**
- **As 8 bases normais testadas, a 0% de perda: fp=0 em todas.**
- **Achado real e coerente, ao subir o nível de perda em
  `tcp.connection_refused`:** a revocação cai (esperado — menos
  evidência, mais falso negativo) **e também aparecem falsos positivos**
  (ex.: base 1, perda 20%: vp=5, fp=3, fn=5; base 2, perda 20%: vp=7,
  fp=4, fn=3). Isso bate com a pista já registrada no CLAUDE.md original
  (seção 2: "perda na captura cria alarmes falsos"), agora confirmada
  com dado real, sistematicamente, para uma regra que a pista original
  nem citava (a pista citava `tcp.no_syn_ack`, `http.no_response` e
  `dns.no_response` — `tcp.connection_refused` é um achado novo desta
  sessão, não estava na lista original).
- Estes resultados de 40 bases **foram mantidos** (não apagados como os
  testes de fumaça de outras campanhas) porque usam o plano oficial sem
  nenhuma alteração de protocolo — não há motivo para descartar e
  regerar, a não ser que o protocolo mude antes do congelamento. Faltam
  as outras 24 bases (6 perfis normais restantes: `cliente_lento`,
  `rajada`, `reordenacao_leve`, `handshake_lento`,
  `dns_repetido_legitimo`, `conexao_curta`) para fechar D1 por completo.








## 2027-01-01 — D1 completo (320/320 linhas)

Rodei `executor_d1.py --continuar` sem limite: as 24 bases restantes
(os 6 perfis normais que faltavam) terminaram em ~50s. **D1.csv agora
tem as 320 linhas esperadas.**

Verificação final, exaustiva (todas as linhas, não amostra):
- **As 32 réplicas de perfil normal (8 perfis × 4 réplicas), a 0% de
  perda: fp=0 em todas, sem exceção.**
- **As 32 bases de anomalia (8 regras × 4 réplicas), a 0% de perda:
  vp=10, fp=0, fn=0, vn=30 em todas, sem exceção.**

D1 está pronto para a análise (Fase 5) assim que ela existir. Os 5
níveis de perda de cada base já estão gravados em
`01_dados_brutos/D_deteccao/D1.csv` (métricas agregadas) e
`D1_pares_sessao_regra.csv` (todo par sessão×regra, individual, para
reanálise sem precisar rodar o NEXUS de novo).

## 2027-01-01 — D2 completo (80/80 casos)

Rodei `unshare -Urn python3 executor_d2.py --continuar` sem limite. Os
80 casos oficiais (20 SSH antigo, 20 SSH atual, 20 TLS obsoleto, 20 TLS
atual) terminaram em ~2min30s. `D2.csv` agora tem as 80 linhas
completas (antes só havia amostras de validação, sem tabela oficial
gravada).

Conferência (contagem exaustiva, via `csv.DictReader`, não amostra):

- **D2-ssh-antiga (n=20, `ocorreu=True` em todos):** `detectado=False`
  em 20/20. Confirma oficialmente, com dado completo (não mais só os
  20 rodados como validação pontual citados no relatório anterior), a
  revocação de 0% para `check_outdated_ssh`/`check_old_ssh_version`
  já prevista pela leitura de código na Fase 0.
- **D2-ssh-atual (n=20, `ocorreu=False` em todos):** `detectado=False`
  em 20/20 — zero falsos positivos, mas pelo mesmo motivo errado (a
  regra não dispara para ninguém, independente da versão).
- **D2-tls-obsoleta (n=20, `ocorreu=True` em todos):** `status=falha_ambiente`
  em 20/20, com a mesma mensagem (`NO_PROTOCOLS_AVAILABLE`) já
  registrada em LIM-001. Nenhuma resposta foi simulada; os 20 casos
  ficam oficialmente sem medição.
- **D2-tls-atual (n=20, `ocorreu=False` em todos):** `detectado=False`
  em 20/20 — zero falsos positivos.

Nenhuma linha nova em `REGISTRO.md`/`BUG-xxx.md`/`LIM-xxx.md`: o
resultado só confirma com n completo o que já estava documentado
(BUG do SSH e LIM-001 do TLS), não revela nada novo.

D2 está pronto para a análise (Fase 5). Faltam, na Fase 2: o
comparador C × TShark + executor de C, o módulo de análise estatística,
o piloto formal de M/V, o teste da análise contra erro injetado e o
congelamento do protocolo.

## 2027-01-01 — Fase 2, campanha C: executor + DESVIO-007 (corrida na captura)

Antes de escrever o executor/comparador de C, testei de novo os
geradores de C01-C06 (os que usam rede real) rodando cada um várias
vezes seguidas, porque eles nunca tinham sido rodados sistematicamente
— só validados pontualmente na Fase 2 anterior.

### DESVIO-007: `capturar_af_packet` perde todos os pacotes quando o tráfego termina rápido demais (script de teste, não NEXUS)

- **Sintoma:** `gerador_c_tcp.py C01 <semente> saida.pcap` devolvia
  `{"packets": 0, ...}` em 2 de 3 execuções consecutivas, mesmo com as
  conexões TCP completando normalmente (o `assert resposta ==
  dados[::-1]` dentro do gerador nunca falhou — o tráfego aconteceu,
  só não foi capturado).
- **Reprodução:** isolada e confirmada 3/3 vezes rodando só `gerador_c_tcp.py
  C01` repetidamente com sementes diferentes (ver histórico de comandos
  nesta sessão); a taxa de falha girava em torno de 2/3.
- **Causa:** a função antiga `comum.capturar_af_packet(interface, destino,
  duracao_s, ...)` fazia: iniciar a thread de captura, e IMEDIATAMENTE
  `time.sleep(duracao_s)` — sem esperar a thread de fato terminar de
  criar o socket `AF_PACKET` e chamar `bind()`. Nos três pontos de
  chamada (`gerador_c_tcp.py`, `gerador_c_app.py`, 4 funções no total),
  o padrão era: iniciar uma thread separada de tráfego PRIMEIRO, e só
  depois chamar `capturar_af_packet` (que bloqueia por `duracao_s`). Se
  o tráfego (poucas conexões TCP pequenas em loopback, sem atraso
  artificial em C01) terminasse antes de a thread de captura acabar de
  montar o socket — o que é comum, já que criar um socket raw e dar
  `bind()` nele envolve uma chamada de sistema não instantânea — todos
  os pacotes daquele tráfego eram perdidos, sem erro nem aviso.
- **Por que não apareceu antes:** a validação pontual da Fase 2 anterior
  rodou cada gerador só 1-3 vezes e, por sorte, calhou de pegar execuções
  em que a captura venceu a corrida (comum em máquina ociosa, mas não
  garantido). Isso é exatamente o risco que a seção 1 regra 5 do
  CLAUDE.md descreve: "é proibido repetir até dar certo e guardar só a
  boa" — eu não fiz isso de propósito, mas o padrão de teste anterior
  (rodar poucas vezes, aceitar se deu certo) tinha o mesmo efeito
  estatístico de mascarar uma falha intermitente.
- **Correção:** refatorei `comum.capturar_af_packet` em duas etapas —
  `iniciar_captura_af_packet()` (bloqueia até o socket confirmar `bind()`
  via um `threading.Event` interno, ou lança erro se isso não acontecer
  em 2s) e `.finalizar()` (para a captura e grava o pcap). Os quatro
  pontos de chamada (`gerador_c_tcp.gerar`, `gerador_c_app.gerar_c04/05/06`)
  foram reordenados para iniciar a captura ANTES de começar o tráfego.
- **Verificação pós-correção:** 10/10 execuções de C01, 3/3 de C02, 3/3
  de C03, 3/3 de cada um de C04/C05/C06 — todas com pacotes > 0,
  nenhuma corrida observada.
- **Impacto nos dados desta campanha:** nenhum dado oficial foi afetado
  — este desvio foi pego na construção do executor de C, antes de
  qualquer coleta oficial de C. Os arquivos de teste usados para
  reproduzir e confirmar a correção (em `/tmp/c_test/`, fora do
  repositório) não fazem parte da campanha.
- **Classificação:** origem = script de teste (meu, `comum.py`), não
  NEXUS nem TShark.

### DESVIO-008: descarte silencioso pelo kernel sob rajada (buffer padrão pequeno demais)

- **Sintoma:** mesmo depois do DESVIO-007, uma execução isolada de
  `gerador_c_tcp.py C01` produziu uma conexão (porta de cliente 43852)
  cujo `client_to_server.bin` reconstruído pelo `traffic follow
  --save-raw` tinha só 31.856 dos 35.424 bytes esperados pela verdade do
  gerador (SHA-256 não batia), e a resposta do servidor (`server_to_client.bin`)
  saiu **vazia** (0 bytes) nas 5 conexões daquela captura — apesar de o
  `assert resposta == dados[::-1]` dentro do próprio gerador nunca ter
  falhado (ou seja, o round-trip TCP aconteceu de verdade, só não foi
  capturado por completo).
- **Hipóteses testadas, em ordem:**
  1. *"NEXUS reconstrói TCP errado"* — verificada com TShark direto no
     pcap: somando `tcp.len` dos pacotes com `tcp.srcport==8080` (servidor
     para cliente) para a porta 43852, o total é **zero** — ou seja, os
     pacotes de resposta do servidor simplesmente não estão no arquivo.
     Não é reconstrução errada do NEXUS; os bytes nunca chegaram ao
     arquivo. **Descartada.**
  2. *"A conexão não terminou a tempo do `espera_final_s`"* — descartada
     também, porque nem um único pacote do servidor apareceu no pcap
     para essa porta (não é uma questão de FIN faltando no fim, é
     ausência total de uma direção inteira).
  3. *"O socket `AF_PACKET` está descartando quadros por buffer cheio,
     sob a rajada de 5 conexões TCP simultâneas em loopback"* —
     confirmada com evidência direta do kernel: `getsockopt(SOL_PACKET,
     PACKET_STATISTICS)` (`tp_drops`) é o contador oficial de quadros
     perdidos pelo kernel antes de chegarem ao `recv()` da aplicação.
- **Causa confirmada:** o socket `AF_PACKET` usava o buffer de recepção
  padrão do sistema (`SO_RCVBUF` ≈ 208 KiB). Sob rajada — várias conexões
  TCP gerando tráfego ao mesmo tempo em threads separadas, competindo
  pelo GIL com a própria thread de captura — o buffer do kernel enche
  mais rápido do que a thread Python consegue drenar com `recv()`, e o
  kernel descarta os quadros excedentes silenciosamente (sem erro, sem
  exceção — só um contador interno que ninguém olhava).
- **Correção:** `setsockopt(SOL_SOCKET, SO_RCVBUF, 8 MiB)` no socket de
  captura (`comum.CapturaAFPacket`), e exposição do contador de descarte
  do kernel (`estatisticas_kernel()`/`kernel_tp_drops`) no resultado de
  `finalizar()`, propagado até o JSON de verdade de cada gerador — assim,
  se o descarte voltar a acontecer (ex.: sob carga de máquina muito maior),
  fica registrado no próprio dado bruto, não escondido.
- **Verificação pós-correção:** 8/8 execuções novas de `gerador_c_tcp.py
  C01` com o buffer maior deram `kernel_tp_drops: 0` e **100% das
  conexões batendo exatamente com o SHA-256 da verdade do gerador**
  (`ferramentas/comum.py`, reconferido via `traffic follow --save-raw`
  manualmente, script de verificação descartado depois de confirmar —
  não fazia parte da campanha).
- **Impacto nos dados desta campanha:** nenhum — pego antes de qualquer
  coleta oficial de C.
- **Classificação:** origem = script de teste (meu, `comum.py`), efeito
  de buffer de SO, não NEXUS nem TShark. Mesma lição da seção 1 do
  CLAUDE.md: a corrida do DESVIO-007 e o descarte do DESVIO-008 são dois
  problemas DIFERENTES que produzem o mesmo sintoma superficial ("faltam
  pacotes") — por isso cada achado foi investigado e confirmado
  separadamente, em vez de assumir que corrigir um resolvia o outro.

## 2027-01-01 — Fase 2, campanha C: executor rodado (400/400) + 2 achados em C06

`executor_c.py --continuar` rodou os 400 testes oficiais de C (40 por
família). 395/400 `status=ok`, determinismo confirmado em todos os 395
(`traffic debug`/`app`/`read`, conforme a família, rodado duas vezes,
saída byte-a-byte idêntica). Os 5 `falha_nexus` e uma divergência
sistemática nos outros 35 de C06 levaram a dois achados, nenhum no
NEXUS:

### DESVIO-009: `comparador_c.comparar_c06` — bug de `.get()` com valor `None` e escopo errado do campo ALPN

- **Sintoma 1 (crash, 5/40 casos de C06):** `AttributeError: 'NoneType'
  object has no attribute 'get'`, sempre nos casos em que o certificado
  TLS não é confiável (`confia=False` no gerador) ou está vencido — ou
  seja, exatamente quando o handshake é abortado de propósito.
- **Causa confirmada:** `sessao.get("negotiated", {})` só usa o valor
  padrão `{}` quando a CHAVE `"negotiated"` está ausente. Quando o
  handshake aborta, o NEXUS grava `"negotiated": null` explicitamente
  (a chave existe, o valor é `None`) — `.get()` então devolve `None`
  mesmo com o padrão `{}`, e a chamada seguinte (`negociado.get(...)`)
  estoura. Reproduzido isolando C-237 (semente 343110793): o NEXUS
  reporta corretamente `"negotiated": null` e um alerta TLS
  `unknown_ca` enviado pelo cliente — comportamento correto do NEXUS,
  bug só na leitura do meu comparador.
- **Sintoma 2 (divergência sistemática, 27 registros nos outros 35/40
  de C06, sem crash):** `negotiated.alpn` do NEXUS sempre `None` contra
  o ALPN que a verdade do gerador diz ter sido negociado, mas **só** nas
  sessões TLS 1.3.
- **Causa confirmada:** não é bug, é limitação estrutural do protocolo
  TLS 1.3 — documentada em `04_bugs_e_limitacoes/limitacoes/LIM-002.md`
  com reprodução completa (NEXUS e TShark, os dois, não conseguem ver o
  ALPN negociado em TLS 1.3, porque ele viaja dentro do
  `EncryptedExtensions` cifrado; só o ALPN OFERECIDO, que vai em claro
  no `ClientHello`, é visível). O bug real era do comparador: ele exigia
  concordância nesse campo para TODA sessão TLS, sem exceção.
- **Correção:** `comparador_c.comparar_c06` — `sessao.get("negotiated")
  or {}` (cobre chave ausente E valor `None`); e o campo `alpn` só entra
  em `campos_comparados`/`campos_concordantes` quando a versão NÃO é
  TLS 1.3. `version` e `resumed` continuam comparados em toda sessão,
  incluindo TLS 1.3.
- **Bug adicional encontrado ao testar a correção:** o resumo final da
  função ainda devolvia `"campos_comparados": len(verdade)` (código
  antigo, de antes da reestruturação), em vez do acumulador `comparados`
  novo — dava uma conta absurda (`concordantes > comparados`) num teste
  de verificação manual antes de eu rodar de novo oficialmente. Corrigido
  antes de qualquer nova coleta.
- **Verificação pós-correção:** reproduzi C-237 (crash) e C-238 (ALPN
  TLS 1.3) manualmente — os dois agora dão 100% de concordância, sem
  itens divergentes.
- **Classificação:** os dois bugs são do meu comparador
  (`comparador_c.py`), não do NEXUS. A causa raiz do sintoma 2
  (inacessibilidade do ALPN negociado em TLS 1.3) é uma limitação real e
  documentada (LIM-002), não um bug de ninguém.
- **Resolvido, com autorização explícita do autor:** as 40 linhas
  antigas de C06 (5 `falha_nexus` + 35 com `campos_concordantes`
  subcontado) foram movidas para
  `01_dados_brutos/C_confiabilidade/invalidados/C06_pre_DESVIO-009.csv`
  (e os `.json.gz` correspondentes para
  `invalidados/saidas_c_C06_pre_DESVIO-009/`) — nada foi apagado, só
  separado do conjunto ativo. `C06` foi rodada de novo
  (`executor_c.py --continuar --familia C06`) com o comparador já
  corrigido: **40/40 `status=ok`, 100% de concordância em todas**
  (146 campos comparados no total: 63 de versão, 55 de retomada de
  sessão, 28 de ALPN em sessões não-TLS1.3). `C.csv`/`C_campos.csv`
  voltaram a ter as 400 linhas oficiais completas, todas refletindo a
  mesma versão do comparador.
- Re-rodei `analisar_c.py` depois da correção:
  **H1 passa a ficar sustentada** — o pior limite inferior do IC95%
  por bootstrap agrupado por captura, entre as 9 famílias dentro de H1
  (excluindo C10), é 1.0 (100%), acima do `X_CONCORDANCIA` de 99%.
  Antes da correção, C06 puxava isso para baixo artificialmente (por um
  bug do meu script, não por um problema real de concordância).

## 2027-01-01 — Piloto formal de 5% em M1, M2 e V

Adicionada a flag `--piloto` em `executor_m1.py`, `executor_m2.py` e
`executor_v.py` (grava em `01_dados_brutos/extras/piloto_m/` ou
`piloto_v/`, nunca no `M.csv`/`V.csv` oficial — evita misturar piloto
com coleta oficial). Rodado um de cada vez, máquina ociosa, conforme
CLAUDE.md seção 9 (M e V nunca em paralelo entre si nem com outra
campanha).

- **M1 (12/240 = 5%):** 12/12 `status=ok`. Tempos de 1,1 s a 23,2 s
  (cenários pequenos vs. `um_fluxo`/200 mil pacotes com `traffic debug`,
  que carrega tudo). Soma = 166,9 s para 12 testes → média 13,9 s/teste.
  **Extrapolação para as 240 oficiais: ≈ 56 min.**
- **M2 (8/160 = 5%):** 8/8 `status=ok`. Tempos de 68,4 s a 73,0 s
  (esperado: cada teste tem 60 s de tráfego + sobrecarga de
  inicialização/captura). Média 69,7 s/teste.
  **Extrapolação para as 160 oficiais: ≈ 3 h 6 min** — bate com a
  estimativa de "cerca de 3 h" do CLAUDE.md seção 9.
  Achado consistente com a sondagem da Fase 0: a 20.000 pps/60s,
  `loss_kernel` real e substancial (ex.: 376.943 de ~1,2 milhão de
  pacotes numa das execuções), `taxa_nao_atingida=False` (a taxa pedida
  foi enviada corretamente, a perda é na captura, não no envio).
- **V (20/400 = 5%):** 20/20 `status=ok`, `taxa_nao_atingida=False` em
  todas (taxa real sempre dentro de 2% da taxa alvo). Tempos de 23,3 s
  a 36,1 s (perfis `tcp_http` tendem a levar um pouco mais que `udp` por
  causa do handshake e da reconstrução HTTP). Soma ≈ 503,6 s para 20
  testes → média 25,2 s/teste. **Extrapolação para as 400 oficiais:
  ≈ 2 h 48 min** — também compatível com a estimativa de "cerca de 2 h"
  do CLAUDE.md seção 9 (a diferença provavelmente vem da amostra do
  piloto ter sorteado, por acaso, mais casos com `perfil=tcp_http`/taxas
  altas do que a média da população completa).
  Achado consistente com a sondagem da Fase 0 e com o piloto de M2: a
  40.000 pps/UDP, `loss_kernel=249.672` pacotes reais perdidos; a
  10.000 pps, zero perda — dentro da faixa prevista por H4 (joelho
  entre 10k e 20k pps).
- Nenhum erro inesperado, nenhuma observação fora do previsto nos 3
  pilotos. **Nenhum ajuste de protocolo foi necessário** — os
  executores já estavam corretos (achados anteriores de DESVIO-001 e
  sondagem da Fase 0 já tinham sido incorporados antes deste piloto).
- **Estimativa total de tempo de coleta oficial (tráfego + inicialização,
  sem contar D1/D2/C que já estão feitos):** M1 ≈ 56 min + M2 ≈ 3 h 6 min
  + V ≈ 2 h 48 min ≈ **6 h 50 min** no total, rodando uma campanha de
  cada vez como o protocolo exige. Mais alto que o "~5 h 30 min" somado
  da seção 9 do CLAUDE.md (2h V + 3h M2 + 1h30 testes prolongados,
  que são contas distintas) — a diferença principal é que aquele
  cálculo não incluía M1 explicitamente.

### Achado importante no piloto de M2: dois casos já ultrapassam `Y_MEMORIA` (H3 em risco)

- **Observação inicial:** `M-354` (`taxa_pps=10000`, `cenario=degradado`,
  60 s) deu `rss_pico_bytes=593.616.896` (**566,1 MiB**) — acima do
  `Y_MEMORIA` de 512 MiB que H3 exige que **todas** as execuções ao
  vivo fiquem abaixo.
- **Reproduzido 3x** (execução original + 2 repetições manuais, mesma
  semente 1466267933, fora do executor oficial): 566,1 / 563,4 /
  564,8 MiB — variação pequena (±3 MiB), não é ruído.
- **Ao olhar a tabela completa do piloto, achei um caso pior ainda:**
  `M-364` (`taxa_pps=20000`, `cenario=um_fluxo`, 60 s) deu
  **754,1 MiB** — bem mais alto que `M-354`, e `um_fluxo` não tem nada
  a ver com retransmissão/reordenação. Isso me fez abandonar a hipótese
  inicial (só timeout de 120 s em tráfego degradado) e olhar os dados
  com mais cuidado antes de concluir qualquer coisa.
- **Evidência mais forte, olhando `buffered_stream_bytes` e
  `evicted_flows` das 8 execuções do piloto:**

  | id_teste | taxa | cenário | RSS pico (MiB) | buffered_stream_bytes | evicted_flows |
  |---|---|---|---|---|---|
  | M-364 | 20000 | um_fluxo | 754,1 | 244.054.608 | 0 |
  | M-354 | 10000 | degradado | 566,1 | 267.936.000 | 0 |
  | M-249 | 2000 | um_fluxo | 325,8 | 115.834.208 | 0 |
  | M-275 | 2000 | degradado | 189,5 | 83.655.000 | 0 |
  | M-293 | 5000 | pacotes_pequenos | 212,7 | 3.197.440 | 0 |
  | M-264 | 2000 | muitos_fluxos | 188,7 | 4.685.000 | 0 |
  | M-260 | 2000 | pacotes_pequenos | 104,1 | 1.277.440 | 0 |
  | M-258 | 2000 | pacotes_pequenos | 94,6 | 1.277.440 | 0 |

  **`evicted_flows=0` nas 8 execuções, sem exceção**, e `rss_pico_mib`
  acompanha `buffered_stream_bytes` de perto (alto nos dois cenários que
  mantêm fluxo(s) aberto(s) o teste inteiro — `um_fluxo`, que é UM fluxo
  contínuo por desenho, e `degradado`, cujas retransmissões/reordenação
  plausivelmente impedem o fluxo de fechar normalmente —, baixo nos dois
  cenários que completam muitas conexões curtas — `pacotes_pequenos`,
  `muitos_fluxos`).
- **Hipótese revisada (ainda não confirmada):** o NEXUS mantém em
  memória os bytes de reconstrução (`buffered_stream_bytes`) de todo
  fluxo que permanece ABERTO (sem FIN/RST visto, ou sem atingir o
  timeout de expiração), e isso cresce aproximadamente com o total de
  bytes transferidos nesse fluxo — por isso escala com taxa × duração
  quando o fluxo nunca fecha. Isso bate com o aviso já existente no
  CLAUDE.md seção 5.1 ("fluxos parados só expiram após 120 s; 60 s não
  provam que a memória estabiliza"), mas o mecanismo proposto aqui
  (buffer de reconstrução de um fluxo aberto, não só "flow parado
  esperando expirar") é mais específico e tem evidência direta
  (`buffered_stream_bytes`), não só raciocínio por analogia.
- **O que ficou descartado:**
  - *"Erro na minha técnica de amostragem de RSS"* — descartada: a
    mesma técnica dá valores baixos e consistentes nos 4 casos de
    `pacotes_pequenos`/`muitos_fluxos` da mesma rodada.
  - *"É específico do cenário `degradado`"* — descartada como hipótese
    única: `um_fluxo` (sem nenhuma degradação) deu o valor mais alto de
    todos (754 MiB), então o fator comum não é "tráfego degradado", é
    "fluxo que não fecha".
- **Classificação: HIPÓTESE, não causa confirmada.** Para confirmar que
  o crescimento é limitado (satura em algum ponto, ex.: quando o fluxo
  afinal expira aos 120 s ou quando um limite interno de buffer é
  atingido) e não ilimitado, é preciso olhar a SÉRIE temporal de RSS
  (não só o pico) ao longo de uma janela mais longa — exatamente o
  propósito dos 3 testes prolongados de 30 min em `extras/` (CLAUDE.md
  seção 5.1, ainda não rodados). **Não mudei a duração dos 400 testes
  oficiais de M2 por causa disso** — seria alterar o método depois de
  ver o resultado, que o protocolo proíbe.
- **Impacto em H3:** com 8 das 160 execuções oficiais de M2 já
  amostradas (piloto), 2 já ultrapassam `Y_MEMORIA` (e o pior caso
  sequer envolve tráfego degradado). Como o critério de H3 é "o MAIOR
  RSS de TODAS as execuções" ficar abaixo do limite, **H3 tem risco real
  de não ser sustentada** na coleta oficial — sobretudo porque a
  coleta oficial inclui `um_fluxo` a 20.000 pps (o pior caso do piloto)
  entre as 10 repetições de cada uma das 16 combinações de M2, não só
  uma vez. Isto não é uma conclusão ainda, é um alerta a verificar com
  os 160 testes completos, registrado aqui para não virar surpresa
  depois (CLAUDE.md seção 10: "não esconder resultado ruim no apêndice").
- **Não é um bug do NEXUS nem do meu script** (até prova em contrário) —
  na hipótese mais provável, é consequência esperada de reter bytes de
  reconstrução de um fluxo genuinamente aberto, não um comportamento
  incorreto. Não abri `BUG-xxx.md`; se os testes prolongados mostrarem
  crescimento sem limite (não apenas alto, mas continuamente crescente
  além de qualquer timeout ou tamanho razoável), isso reabre a
  discussão sobre se é limitação ou bug.

## 2027-01-01 — Teste da análise contra erro injetado (CLAUDE.md Fase 2)

Exigência explícita do protocolo: "Teste também se a análise detecta
erro: injete um resultado errado de propósito e veja se ela acusa."
Isto é diferente de já ter testado `estatistica.py` isoladamente (feito
antes, com injeção de erro na mediana/proporção) — aqui o teste é nos
próprios scripts `analisar_*.py`, sobre dado de campanha de verdade.

- **Procedimento:** copiei `D1.csv` para fora do repositório (não
  editei o arquivo oficial), somei +5 ao `vp` da primeira linha com
  `tipo=anomalia` (`D-001`, de 10 para 15 — mas a coluna também tem
  `fn`/`fp`/`vn` inalteradas, então o total deixa de bater com as 40
  sessões da base), e rodei `construir_matriz` +
  `conferir_segundo_calculo` de `analisar_d1.py` contra essa versão
  corrompida, mantendo `D1_pares_sessao_regra.csv` (a fonte
  independente) intocado.
- **Resultado: o teste PASSOU.** `conferir_segundo_calculo` acusou a
  divergência: `('tcp.connection_refused', 0) [vp]: D1.csv (só
  anomalia) tem 45, recalculado (anomalia+normal) tem 40 — deveria ser
  >=`. O recálculo independente (direto de
  `D1_pares_sessao_regra.csv`, sem reaproveitar a lógica do executor)
  discordou do valor corrompido e isso foi sinalizado, exatamente como
  deveria.
- Nenhum arquivo oficial foi alterado neste teste — tudo rodou em
  `/tmp`, apagado depois.

## 2027-01-01 — Protocolo congelado (fim da Fase 2)

Tag local `protocolo-congelado` criada. Nenhum ajuste de protocolo foi
necessário depois do piloto de M1/M2/V — os executores já estavam
corretos. Checkpoint apresentado ao autor (resumo das hipóteses,
achados, tempo estimado). A partir daqui, qualquer mudança de
hipótese/métrica/critério exigiria um desvio formal registrado na
seção 6 do PROTOCOLO.md, não uma edição silenciosa.

Início da Fase 3: coleta oficial de M1 (240), M2 (160) e V (400) — as
únicas campanhas que faltam (D1, D2 e C já estão 100% completas e
oficiais).

## 2027-01-01 — M1 oficial completo (240/240)

`executor_m1.py --continuar` rodou até o fim sem interrupção: 240/240
`status=ok`. Próximo passo: M2 (dentro de `unshare -Urn`, nunca em
paralelo com M1 ou V).
