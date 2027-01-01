# Protocolo experimental — campanha de 1.600 testes do NEXUS

Congelado no commit indicado em [`ambiente.json`](ambiente.json) (campo
`versao_nexus.commit_versao`). Qualquer mudança depois da tag local
`protocolo-congelado` (ver Fase 2) é análise exploratória, nunca coleta
confirmatória.

## 0. Parâmetros

| Parâmetro | Valor |
|---|---|
| VERSAO | `ecb8f97b3fc8062458c927f278e4499a2f289880` (ver seção "Desvios" abaixo — `a563fb0` não existe no repositório) |
| TESTES_POR_CAMPANHA | 400 (1.600 no total) |
| X_CONCORDANCIA | 99% |
| Y_MEMORIA | 512 MiB |
| SEMENTE_MESTRA | 20270101 |
| AUTOR | [AUTOR] |

## 1. Objetivo

Medir o comportamento real do NEXUS — não melhorá-lo nem validá-lo como
"bom" — em quatro eixos: uso de memória, velocidade de análise ao vivo,
concordância dos dados decodificados com o TShark, e acerto/erro do motor
de diagnóstico sob perda de pacotes. Resultado ruim documentado vale mais
que resultado bonito sem prova (regra inviolável, seção 1 do CLAUDE.md).

## 2. Hipóteses

| ID | Hipótese | Campanha | Critério de aceitação | Critério de rejeição |
|---|---|---|---|---|
| H1 | O NEXUS concorda com o TShark nos campos que ambos decodificam | C | limite inferior do IC 95% da concordância ≥ 99% (X_CONCORDANCIA) | limite inferior < 99% |
| H2 | Precisão e revocação do diagnóstico caem quando a captura perde pacotes | D | diferença pareada (revocação a 20% − revocação a 0%) negativa, IC 95% não inclui zero | IC 95% inclui zero, ou diferença não-negativa |
| H3 | A memória na captura ao vivo fica abaixo de 512 MiB (Y_MEMORIA), mesmo com taxa crescente | M | maior RSS entre todas as execuções ao vivo de M < 512 MiB | qualquer execução com RSS ≥ 512 MiB |
| H4 | A taxa máxima sem perda está entre 10.000 e 20.000 pacotes/s no perfil UDP | V | nenhuma execução a 10.000 pps perde pacote, e a maioria das execuções a 20.000 pps perde | qualquer perda a 10.000 pps, ou perda em menos da maioria a 20.000 pps |
| H5 | Uma política de alerta (escolhida em dados de calibração separados) reduz falsos positivos sem aumentar falsos negativos, comparada à política padrão | D | FP cai com IC 95% que não inclui zero **e** revocação não cai mais de 1 ponto percentual | IC do FP inclui zero, ou revocação cai mais de 1 p.p. |

Notas de desenho:

- H5 exige uma linha de base (política padrão A) para que "redução" tenha
  sentido comparativo; a política alternativa (B) é escolhida só nas 80
  capturas de calibração de `extras/`, nunca nas 320 de D1.
- H4 é uma afirmação sobre esta máquina, sob este protocolo de geração de
  tráfego (UDP de 200 B, veth, emissor isolado por `taskset`) — não é uma
  alegação sobre qualquer hardware.
- "Hipótese não sustentada" é uma conclusão válida. Não há recoleta para
  tentar confirmar uma hipótese que os dados contrariam.

## 3. Variáveis, rótulos e consequências previstas

### 3.1 Campanha M — memória

**Independentes:** cenário (um_fluxo, pacotes_pequenos, muitos_fluxos,
degradado), tamanho (10 mil / 50 mil / 200 mil pacotes), modo (`traffic
debug` vs `traffic monitor --read`), taxa ao vivo (2k/5k/10k/20k pps),
repetição (1 a 10, mesma entrada determinística — mede variação da
máquina, não evidência nova).

**Dependentes:** RSS amostrado externamente via `/proc/PID/statm` a cada
0,5 s; pico de RSS; RSS antes do tráfego; MiB por mil pacotes; MiB por mil
fluxos; inclinação do RSS no terço final da execução; `buffered_stream_bytes`;
`evicted_flows` (ambos de `traffic/pipeline.py::CapturePipeline.statistics()`).

**Por que não usar `max_rss_kib` do próprio NEXUS:** é o pico desde o início
do processo Python (`resource.getrusage(...).ru_maxrss`,
`traffic/pipeline.py`), nunca diminui — não serve para curva nem para
detectar vazamento. Por isso a amostragem externa via `/proc/PID/statm` é
obrigatória.

**Consequência prevista:** taxa mais alta → RSS de pico mais alto (fila
maior ocupada) e possivelmente mais `evicted_flows`, se `max_flows` for
atingido. Tamanho maior → RSS de pico mais alto em `traffic debug` (carrega
tudo) e achatado em `traffic monitor --read` (processamento em fluxo).

**Exclusão:** os 3 testes prolongados de 30 min (expiração de fluxo,
`stream_idle_seconds=120s`) ficam em `extras/`, fora dos 400 — servem só
para checar estabilização, não para H3.

### 3.2 Campanha V — velocidade ao vivo

**Independentes:** taxa alvo (2k/5k/8k/10k/12,5k/15k/20k/40k pps), perfil
(`udp` 200 B, `tcp_http` conexão completa), repetição (1 a 25, mesma
condição — mede variação da máquina).

**Dependentes:** pacotes enviados e taxa realmente atingida (calculada pela
janela de tráfego, não pelo `packets_per_second` do NEXUS, que divide pelo
tempo total incluindo ociosidade — os dois valores são registrados);
`captured_packets`, `analyzed_packets`; perda na fila (`loss.queue`); perda
no kernel (`source.counters()`); latência de fila e de processamento
(média, p50, p99, máximo — os percentis do NEXUS são limite superior de
faixas em potências de dois, nunca o valor exato); CPU; `queue.high_water`;
tempo para esvaziar a fila após o fim do envio.

**Rótulo `taxa_nao_atingida`:** se a taxa real ficar mais de 2% abaixo do
alvo, a linha permanece na tabela com esse rótulo, e a análise usa a taxa
real (não o alvo) como variável independente efetiva.

**Resultado principal:** maior taxa sem perda (equivalente ao conceito de
throughput da RFC 2544) e a curva completa de perda por taxa.

**Consequência prevista:** perda na fila cresce sub-linearmente até um
joelho e então cresce mais rápido que a taxa — esperado entre 10k e 20k
pps (H4). Perfil `tcp_http` deve perder a taxas mais baixas que `udp` (mais
processamento por pacote: reassembly, dissecação HTTP).

**Exclusão:** nenhuma execução de V entra em H1 (campanha diferente).

### 3.3 Campanha C — confiabilidade

**Independentes:** família (C01–C10), captura (1 a 40 por família, semente
própria — não é repetição, é evidência nova por captura).

**Três fontes, nesta ordem de autoridade:** (1) verdade do gerador (sabe o
que foi enviado); (2) TShark (referência, não verdade absoluta); (3) NEXUS.

**Dependentes:** contagem de pacotes; concordância campo a campo (mapa
completo na seção 5 abaixo); SHA-256 dos bytes remontados contra os
enviados; eventos TCP do NEXUS contra `tcp.analysis.*` do TShark; erros não
tratados (exceção/crash); determinismo (mesma captura, duas rodadas,
mesma saída).

**Classificação obrigatória de toda divergência** (nunca "erro do NEXUS"
por padrão, nunca "convenção" sem prova): erro do NEXUS | erro ou escolha
do TShark | diferença de convenção | erro do gerador | inconclusivo.

**Diferenças de convenção já conhecidas, a confirmar com dados reais:**

- Mensagens de erro ICMP: o TShark também decodifica os campos do pacote
  original embutido, o que parece divergência de `udp.*`/`dns.*` mas não é.
- `dns.flags.rcode` não existe no TShark para consultas (só respostas); o
  NEXUS devolve 0 nesse caso — comparar só quando ambos têm o campo.
- Checksum `bad` pode ser efeito de offload de placa de rede, não erro de
  cálculo — checar `ethtool -k` da interface usada.

**Exclusão:** C10 (pacotes malformados) mede ausência de travamento/exceção,
não concordância de campo — fica fora de H1.

### 3.4 Campanha D — falsos positivos e negativos

**D1 — tráfego (320):** independentes = capturas-base (64: 32 com anomalia
em 8 regras × 4 bases, 32 só tráfego normal) × nível de perda (0/1/5/10/20%,
pareado: o pacote removido a 1% também some a 5%, 10% e 20%).

Regras avaliadas: `tcp.connection_refused`, `tcp.no_syn_ack`,
`tcp.retransmission`, `tcp.zero_window`, `tcp.overlap_conflict`,
`dns.no_response`, `dns.servfail`, `http.server_error`.

**Unidade de avaliação:** o par (sessão, regra) — 40 sessões por captura-base
(10 com a anomalia, 30 sem), avaliadas contra cada uma das 8 regras.

**Dois rótulos por anomalia sob perda:** `ocorreu` (aconteceu na rede, do
ponto de vista do gerador) e `observavel` (a evidência mínima ainda está no
arquivo após a perda simulada). Separa falso negativo por falta de
evidência (nenhuma ferramenta evitaria) de falso negativo por falha da
regra. `ocorreu` é a métrica principal de H2; `observavel` é mostrado ao
lado.

**Consequências previstas entre regras** (definidas antes da coleta, nunca
ajustadas olhando a saída do NEXUS): uma sobreposição de sequência
(`tcp.overlap_conflict`) também é, por definição, um reenvio
(`tcp.retransmission`) — contam as duas. Um SYN repetido sem resposta
(cenário de `tcp.no_syn_ack`) também é um reenvio de SYN — idem.

**Alertas fora da lista de 8** vão para tabela à parte ("não avaliados").
`tcp.capture_loss` disparando numa captura com perda simulada é acerto
(o NEXUS está certo em dizer que faltam bytes), não alarme falso.

**Métricas por regra e por nível de perda:** VP, FP, FN, VN, precisão,
revocação, F1, taxa de falsos positivos, MCC. Denominador zero → `indefinido`
por escrito, nunca 0 nem 1.

**D2 — serviços (80):** 40 banners SSH (20 versão 4–7 = positivo para
`check_outdated_ssh`/`check_old_ssh_version`; 20 versão 8+ = negativo) + 40
servidores TLS na porta 443 (20 em TLS 1.0/1.1 = positivo para
`check_obsolete_tls`, RFC 8996; 20 em TLS 1.2/1.3 = negativo).

**Achado confirmado por leitura direta de código antes da coleta** (não é
suposição — código lido e citado; a confirmação *empírica*, com o gerador
rodando de verdade, é o próprio objetivo de D2):

- `fingerprint/service.py:283` monta a evidência de banner como
  `f"{description}; observed: {preview}"` (ex.: `"SSH identification
  string; observed: SSH-2.0-OpenSSH_4.2"`).
- `vuln/checks.py:94` (`check_outdated_ssh`) e
  `assessment/security.py:273` (`check_old_ssh_version`) testam
  `observation.startswith(prefix)` com `prefix` literalmente
  `"SSH-2.0-OpenSSH_4."` etc. Como a string real começa com `"SSH
  identification string; observed: ..."`, `startswith` nunca é
  verdadeiro — as duas funções nunca disparam, para nenhuma versão.
- Ambos os call sites (`vuln/checks.py:368-370`,
  `assessment/security.py:366-369`) passam `item.observation` sem nenhuma
  transformação antes de chamar a função — não há nenhum ponto no caminho
  que corrija isso.
- `vuln/checks.py:129` (`check_obsolete_tls`) exige
  `observation.state == "observed"`; `fingerprint/http.py:338` captura
  `ssl.SSLError` do handshake e devolve `state="error"` — se o OpenSSL
  local recusar TLS 1.0/1.1 (comportamento padrão em distribuições
  recentes via `SECLEVEL`), a regra nunca recebe `tls_version` para
  avaliar.

Isso vira **previsão testável**, não resultado: espera-se 0 positivos nas
40 sessões SSH versão 4–7 e possivelmente 0 positivos nas sessões TLS
1.0/1.1 (dependendo de o OpenSSL local servir essas versões — testar antes
de rodar D2 e registrar qual é o caso). Se o OpenSSL local não servir TLS
1.0/1.1, isso vira limitação de ambiente (seção 8 do CLAUDE.md), não
invalida a confirmação do caminho de código.

**Linha de base e política alternativa (H5):** 80 capturas de calibração
com sementes separadas (fora dos 400), política B escolhida só nelas e
congelada por commit antes de aplicar às 320 capturas de D1.

## 4. Mapa de campos comparados em C (ponto de partida)

| Campo NEXUS | Campo TShark | Família |
|---|---|---|
| `ip.src` / `ip.dst` | `ip.src` / `ip.dst` | C01–C03, C07 |
| `ip.ttl` | `ip.ttl` | C01–C03 |
| `ip.id` | `ip.id` | C01–C03 |
| `ip.len` | `ip.len` | C01–C03 |
| `ip.proto` | `ip.proto` | C01–C03 |
| `tcp.srcport` / `tcp.dstport` | idem | C01–C03 |
| `tcp.seq_raw` | `tcp.seq_raw` | C01–C03 |
| `tcp.ack_raw` | `tcp.ack_raw` | C01–C03 |
| `tcp.window_size_value` | idem | C01–C03 |
| `tcp.analysis.retransmission`/`.out_of_order`/`.duplicate_ack`/`.zero_window` | eventos do NEXUS (`tcp.retransmission`, `tcp.out_of_order`, `tcp.duplicate_acks`, `tcp.zero_window`) | C02 |
| `dns.id`, `dns.flags.rcode`, `dns.qry.name`, `dns.qry.type` | campos equivalentes em `traffic app` | C04 |
| `http.request.method`, `http.response.code`, `http.content_length` | idem | C05 |
| `tls.handshake.version`, `tls.handshake.ciphersuite`, `tls.handshake.extensions_server_name` | idem | C06 |
| `vlan.id`, `arp.opcode`, `icmp.type`/`icmp.code`, `ip.flags.mf`/`ip.frag_offset` | idem | C07 |
| `frame.interface_id`, `frame.time_epoch` (resolução ns) | idem | C08 |
| contagem de pacotes, truncamento por snaplen | `frame.cap_len` vs `frame.len` | C09 |

A lista completa (todo campo efetivamente comparado, incluindo os
adicionados durante a Fase 2) fica em
`ferramentas/mapa_campos_c.json`, gerada pelo script de comparação — este
documento descreve a intenção, aquele arquivo é a fonte de verdade.

## 5. Exclusões e regras de decisão gerais

- Execução que trava, estoura tempo ou dá erro **permanece na tabela**;
  nunca é repetida para "dar certo" (só `falha_ambiente` permite nova
  tentativa, preservando a linha original — ver `status` na seção 6 do
  CLAUDE.md).
- Valores extremos não são removidos das tabelas. Análises que excluem
  algum mostram o resultado com e sem, e o motivo.
- Toda transformação de escala (log1p, padronização) preserva o valor
  original ao lado; nunca aplicada a IP, porta, flag ou identificador.
- O NEXUS tem `traffic preprocess`; a análise desta campanha não depende
  dele como única fonte de cálculo (ver seção 7 do CLAUDE.md) — cada
  métrica principal tem um segundo cálculo independente.

## 6. Desvios de protocolo (vivo — atualizado conforme a campanha avança)

| Data | Desvio | Motivo | Decidido por |
|---|---|---|---|
| 2027-01-01 | VERSAO alterado de `a563fb0` (inexistente no repositório) para `ecb8f97b3fc8062458c927f278e4499a2f289880`, ponta de `feature/preprocessing-engine` após commit de congelamento | `a563fb0` não existe em nenhuma branch local ou remota; `main` não contém `traffic/pipeline.py`, `benchmarks/traffic_benchmark.py` nem as ferramentas de `tests/tools/` citadas na seção 2 — a campanha seria inexequível como escrita contra `main` | Autor (resposta direta à pergunta feita na Fase 0) |

Todo desvio posterior é acrescentado aqui, com data, motivo e autorização,
nunca apagado.
