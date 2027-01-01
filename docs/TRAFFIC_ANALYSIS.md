# Análise de tráfego: referência técnica

Referência do comando `traffic` e do pacote de mesmo nome. A situação frente ao
`AGENTS.md` está em [Estado das funcionalidades](#estado-das-funcionalidades); o
relatório formal das mudanças, em
[evolution/RELATORIO_TRAFFIC_016.md](evolution/RELATORIO_TRAFFIC_016.md).

1. [Arquitetura](#arquitetura)
2. [Comandos](#comandos)
3. [Dissectors](#dissectors)
4. [Configuração](#configuração)
5. [Diagnósticos](#diagnósticos)
6. [Fluxos e tempos](#fluxos-e-tempos)
7. [Captura contínua](#captura-contínua)
8. [Arquivos e exportação](#arquivos-e-exportação)
9. [Reassembly TCP](#reassembly-tcp)
10. [BPF](#bpf)
11. [Componente nativo](#componente-nativo)
12. [Benchmark](#benchmark)
13. [Validação](#validação)
14. [Segurança e privacidade](#segurança-e-privacidade)
15. [Estado das funcionalidades](#estado-das-funcionalidades)

## Arquitetura

```text
arquivo ──> pcap.CaptureReader ─┐
                                ├─> analysis.TrafficAnalyzer ─> CLI / relatório / eventos JSONL
interface ─> libpcap ─> pipeline ┘        │
                                          ├─ segments ─> reassembly ─> dissect (streams)
                                          ├─ dissect (pacotes sem TCP)
                                          ├─ flows, transactions, timing
                                          └─ diagnostics
```

Arquivo e captura contínua usam o **mesmo** motor; a CLI só seleciona e apresenta.

| Módulo | Responsabilidade |
|---|---|
| `traffic/pcap.py` | Leitura incremental de PCAP e PCAPNG, com metadados |
| `traffic/writer.py` | Escrita de PCAP e PCAPNG |
| `traffic/segments.py` | Enlace → IP → TCP; desfragmentação IP; opções; checksum |
| `traffic/reassembly.py` | Sessões, sequência, sobreposição, lacunas, eventos, expiração |
| `traffic/dissect/` | Contratos, registro, motor e dissectors |
| `traffic/transactions.py` | Pares DNS e HTTP, sessões TLS |
| `traffic/flows.py`, `timing.py` | Fluxos, agregações e métricas de tempo |
| `traffic/diagnostics.py` | Regras com evidência, confiança e limites |
| `traffic/analysis.py` | `TrafficAnalyzer`: motor incremental que une os anteriores |
| `traffic/pipeline.py` | Captura contínua, filas, limites, rotação e estatísticas |
| `traffic/config.py` | Configuração JSON validada |
| `traffic/bpf.py`, `libpcap_backend.py` | BPF e captura pela libpcap |
| `native/traffic_fast.c` | Extração de cabeçalhos TCP em lote (opcional) |

## Comandos

| Comando | Para quê |
|---|---|
| `read` | Pacotes, camada por camada; `-v` mostra todos os campos |
| `stats` | Contagens e metadados do arquivo (leitura incremental) |
| `flows` | Fluxos bidirecionais; `--group-by` agrega |
| `app` | Transações DNS e HTTP e sessões TLS |
| `debug` | Diagnósticos com evidência; `--rule` restringe |
| `timing` | Latências, percentis, ociosidade e rajadas |
| `timeline` | Tráfego por janela; `--events` mostra eventos em ordem |
| `follow` | Streams TCP remontados, com proveniência |
| `export` | Relatório completo em JSON, CSV ou texto |
| `save` | Pacotes selecionados em novo PCAP/PCAPNG |
| `monitor` | Captura e análise contínuas, em JSON Lines |
| `live` | Captura única e limitada |
| `rules`, `dissectors`, `config` | O que existe e o que está configurado |
| `bpf`, `interfaces`, `backends` | Ferramentas de apoio |

```bash
python3 main.py traffic app captura.pcapng --kind tls
python3 main.py traffic debug captura.pcapng --rule dns.no_response --format json
python3 main.py traffic flows captura.pcapng --group-by service
python3 main.py traffic timeline captura.pcapng --events
python3 main.py traffic save captura.pcapng --host 10.0.0.5 --output recorte.pcapng
```

**Seleção.** `--host`, `--port`, `--protocol`, `--contains`, `--filter` e `--bpf`
escolhem pacotes. `flows`, `app`, `debug`, `timing`, `timeline --events` e `export`
analisam **a captura inteira** e depois mantêm as conexões tocadas pela seleção.
Filtrar antes criaria lacunas e "consultas sem resposta" que não existem.

`--protocol` aceita `tcp`, `udp`, `sctp`, `icmp`, `icmpv6`, `arp`, `ipv4`, `ipv6`,
`dns`, `http` e `tls`. IPv4 e IPv6 valem em todos os comandos.

## Dissectors

| Camada | Protocolos |
|---|---|
| Enlace | Ethernet II, 802.3/LLC/SNAP, VLAN e QinQ, Linux cooked v1/v2, loopback, IP puro |
| Rede | IPv4 (opções, checksum), IPv6 (extensões), fragmentação, ARP, ICMP, ICMPv6 e NDP |
| Transporte | TCP, UDP, SCTP (chunks) |
| Aplicação | DNS em UDP e TCP, HTTP/1.x, TLS (parte visível), certificados X.509 |

- **DNS:** todas as seções, compressão, EDNS e tipos comuns; UDP e TCP.
- **HTTP/1.x:** lido do stream remontado: `Content-Length`, chunked com trailers,
  corpo até o fechamento, HEAD/1xx/204/304, `CONNECT` e `Upgrade`, pipelining.
  Contradições entre `Content-Length` e `Transfer-Encoding` são apontadas. Do corpo
  guardam-se tamanho, SHA-256 e uma amostra. HTTP/2 é **somente identificado**.
- **TLS:** separa o que o cliente **anuncia**, o que o servidor **seleciona** e o que
  foi **negociado** (só quando os dois lados chegam a dados cifrados). No TLS 1.3 os
  certificados e a escolha de ALPN são cifrados e não aparecem.

O protocolo de um stream é decidido por `decode_as`, depois pelo **conteúdo** e só
então pela porta. Conteúdo que não corresponde à porta conhecida vira
`app.port_mismatch`, e não um protocolo inventado.

Um byte inválido produz erro na camada, nunca interrupção. Pacotes cortados pelo
snaplen são distinguidos de pacotes malformados.

### Escrever um dissector

[`examples/dissectors/ntp.py`](../examples/dissectors/ntp.py) é um plugin completo.
A classe declara `protocol`, `title`, `bindings`, `requires`, `fields`,
`validations` e `limitations`, e implementa `dissect` (pacote) ou `dissect_stream`
(TCP remontado). O motor:

- converte `DecodeError` em erro de decodificação daquela camada;
- contém qualquer outra exceção e a relata como falha interna do dissector;
- sinaliza campos produzidos e não declarados;
- recusa conflito de porta com outro dissector, salvo `replace=True` ou `decode_as`.

```bash
python3 main.py traffic dissectors            # todos
python3 main.py traffic dissectors tls        # campos, validações e limitações
```

> **Plugins são código Python executado com os seus privilégios.** Só carregue
> arquivos em que confia. Arquivos graváveis por qualquer usuário são recusados.

## Configuração

`--config ARQUIVO` aceita JSON. Só é preciso escrever o que muda;
`traffic config` imprime a configuração efetiva, que pode ser reaproveitada.

```json
{
  "dissectors": {
    "plugins": ["dissectors/ntp.py"],
    "disabled": ["sctp"],
    "decode_as": {"tcp.port": {"8081": "http"}, "udp.port": {"5300": "dns"}}
  },
  "diagnostics": {
    "disabled": ["tcp.out_of_order"],
    "severity": {"tls.obsolete_version": "high"},
    "minimum_severity": "low",
    "thresholds": {"dns_slow": 0.2, "http_slow": 1.0}
  },
  "timing": {"idle_seconds": 30},
  "services": {"names": {"tcp/8081": "painel"}},
  "pipeline": {"queue_packets": 50000, "stream_idle_seconds": 60}
}
```

| Seção | Chaves |
|---|---|
| `dissectors` | `plugins` (relativos ao arquivo de configuração), `disabled`, `decode_as` |
| `diagnostics` | `disabled`, `severity`, `minimum_severity`, `thresholds` |
| `diagnostics.thresholds` | `tcp_handshake_slow`, `tcp_retransmissions_min`, `tcp_retransmissions_medium`, `tcp_duplicate_acks_min`, `tcp_out_of_order_min`, `dns_slow`, `dns_timeout`, `dns_repeats`, `http_slow`, `tls_handshake_slow`, `arp_unanswered_min` |
| `reassembly` | `overlap_policy` (`first`/`last`), `verify_checksums` |
| `timing` | `idle_seconds`, `burst_gap_seconds`, `burst_min_packets` |
| `services` | `names`: `"tcp/8443": "painel"` |
| `pipeline` | `queue_packets`, `backpressure`, `stream_idle_seconds`, `stream_linger_seconds`, `max_stream_bytes`, `max_flows`, `statistics_interval`, `rotate_bytes`, `rotate_files` |

Chave desconhecida, tipo errado ou regra inexistente é **erro** (código 2), com o
caminho da chave. Tempos são em segundos.

## Diagnósticos

Cada achado traz: identificador estável, regra, severidade, categoria, tipo,
confiança, descrição, fluxo, pacotes, instantes, evidência, limitações e
explicações alternativas.

| Tipo | Significado |
|---|---|
| `OBSERVATION` | Lido diretamente na captura |
| `INFERENCE` | Derivado de observações |
| `HYPOTHESIS` | Explicação possível, não confirmada |
| `CONFIRMED` | Garantido pelo próprio protocolo, nos limites da captura |

A ausência de resposta é sempre `OBSERVATION`: a captura não prova que o servidor
não respondeu. Se ela terminou logo após a consulta, a confiança cai para `low`.
Nenhuma regra declara ameaça.

| Regra | Severidade | Tipo | O que indica |
|---|---|---|---|
| `tcp.no_syn_ack` | medium | OBSERVATION | Handshake TCP incompleto |
| `tcp.handshake_unfinished` | medium | OBSERVATION | Handshake TCP incompleto |
| `tcp.connection_refused` | medium | CONFIRMED | Conexão TCP recusada |
| `tcp.reset` | low | OBSERVATION | Conexão TCP com RST |
| `tcp.retransmission` | low | INFERENCE | Retransmissões TCP observadas |
| `tcp.out_of_order` | info | INFERENCE | Possível fora de ordem TCP |
| `tcp.duplicate_acks` | low | OBSERVATION | ACKs duplicados |
| `tcp.zero_window` | medium | CONFIRMED | Janela TCP zerada |
| `tcp.window_exhausted` | low | INFERENCE | Janela TCP esgotada |
| `tcp.out_of_window` | low | OBSERVATION | Sequência TCP inesperada |
| `tcp.capture_loss` | info | INFERENCE | Perda na própria captura |
| `tcp.missing_segments` | low | OBSERVATION | Segmentos TCP ausentes |
| `tcp.overlap_conflict` | high | OBSERVATION | Sobreposição TCP divergente |
| `tcp.incomplete_termination` | info | OBSERVATION | Encerramento TCP incompleto |
| `tcp.one_way` | low | OBSERVATION | Comunicação TCP em um só sentido |
| `tcp.slow_handshake` | low | OBSERVATION | Handshake TCP lento |
| `dns.no_response` | medium | OBSERVATION | Consultas DNS sem respostas observadas |
| `dns.slow` | low | OBSERVATION | Latência DNS elevada |
| `dns.nxdomain` | low | CONFIRMED | DNS NXDOMAIN |
| `dns.servfail` | medium | CONFIRMED | DNS SERVFAIL |
| `dns.refused` | medium | CONFIRMED | DNS REFUSED |
| `dns.id_mismatch` | medium | OBSERVATION | Identificador DNS divergente |
| `dns.repeated` | low | OBSERVATION | Consulta DNS repetida |
| `dns.inconsistent` | info | OBSERVATION | Respostas DNS diferentes |
| `dns.truncated` | info | CONFIRMED | Resposta DNS truncada |
| `dns.tcp_fallback` | info | INFERENCE | DNS refeito por TCP |
| `dns.malformed` | medium | OBSERVATION | Mensagem DNS malformada |
| `http.client_error` | low | CONFIRMED | Resposta HTTP 4xx |
| `http.server_error` | medium | CONFIRMED | Resposta HTTP 5xx |
| `http.no_response` | medium | OBSERVATION | Requisição HTTP sem resposta |
| `http.incomplete` | medium | OBSERVATION | Mensagem HTTP incompleta |
| `http.malformed` | low | OBSERVATION | Inconsistência em mensagem HTTP |
| `http.slow` | low | OBSERVATION | Resposta HTTP lenta |
| `http.protocol_switch` | info | CONFIRMED | Mudança de protocolo |
| `tls.incomplete_handshake` | medium | OBSERVATION | Handshake TLS incompleto |
| `tls.alert` | medium | OBSERVATION | Alerta TLS |
| `tls.certificate_rejected` | medium | CONFIRMED | Certificado TLS rejeitado |
| `tls.probable_rejection` | medium | HYPOTHESIS | Provável recusa cifrada no handshake TLS |
| `tls.obsolete_version` | medium | CONFIRMED | Versão TLS obsoleta selecionada |
| `tls.unoffered_selection` | high | CONFIRMED | Seleção TLS não anunciada pelo cliente |
| `tls.certificate_expired` | medium | CONFIRMED | Certificado fora da validade no instante da captura |
| `tls.name_mismatch` | low | INFERENCE | Certificado não cobre o nome pedido |
| `tls.slow_handshake` | low | OBSERVATION | Handshake TLS lento |
| `app.port_mismatch` | low | OBSERVATION | Conteúdo não corresponde à porta |
| `icmp.unreachable` | medium | CONFIRMED | Destino inalcançável (ICMP) |
| `icmp.time_exceeded` | low | CONFIRMED | Limite de saltos excedido (ICMP) |
| `icmp.packet_too_big` | medium | CONFIRMED | Pacote maior que a MTU (ICMP) |
| `arp.address_conflict` | high | OBSERVATION | Um IP com mais de um MAC |
| `arp.no_reply` | low | OBSERVATION | ARP sem resposta |
| `ndp.address_conflict` | high | OBSERVATION | Um IPv6 com mais de um MAC |

`traffic rules --format json` traz limitações e alternativas de cada uma.

## Fluxos e tempos

Cada fluxo tem contadores por sentido (`a` = `src`, `b` = `dst`), iniciador, estado
TCP, sessões, aplicação, serviço, eventos TCP, completude, intervalos, períodos
ociosos e rajadas. Retransmissões e ordem vêm da remontagem.

`--group-by`: `host`, `port`, `protocol`, `service`, `application`, `direction`,
`interval`. Em `host`, cada fluxo conta nos dois extremos. `direction` supõe que
endereços privados são internos.

`traffic timing` mede handshake TCP e TLS, resposta DNS, primeiro byte HTTP, atraso
de retransmissão e duração de fluxos, com percentis por posto mais próximo.
Handshakes com reenvio ambíguo ficam fora. São instantes **no ponto de captura**.

## Captura contínua

```bash
sudo python3 main.py traffic monitor --interface eth0 --bpf 'port 53 or port 443' \
    --output rede.pcapng --rotate-bytes 100000000 --rotate-files 10 > eventos.jsonl
python3 main.py traffic monitor --read captura.pcapng --streams
```

`captura → fila → decodificação → fluxos → análise → eventos`. Uma thread captura e
outra analisa. Limites: `--duration`, `--max-packets`, `--max-bytes`. Ctrl+C e SIGTERM
encerram analisando o que já foi capturado.

Eventos, um JSON por linha: `start`, `finding`, `stream` (com `--streams`),
`statistics` e `end`. Um achado que se repete em outro intervalo reaparece com o
**mesmo `id`**.

**Perdas, contadas separadamente:**

| Onde | Campo |
|---|---|
| Kernel ou interface | `loss.dropped_by_kernel`, `loss.dropped_by_interface` |
| Fila interna | `loss.queue` |
| Rede ou captura, vistas pelo TCP | achados `tcp.missing_segments` e `tcp.capture_loss` |

**Contrapressão** (`--backpressure`): `drop` descarta e conta; `block` segura a
origem. `auto` usa `drop` ao vivo e `block` em arquivo.

**Memória.** A fila, os fluxos e os bytes em remontagem têm teto. Conexões
encerradas ou ociosas são concluídas e liberadas. Ao exceder `max_stream_bytes`, a
maior é concluída com `closed_by: memory_limit`; o que vier depois aparece como
sessão nova, sem handshake, e os achados dela têm confiança baixa.

**Estatísticas:** pacotes/s, bits/s, CPU, RSS máximo, ocupação da fila e latência de
fila, processamento e emissão. Os percentis são limites superiores de faixas em
potências de dois.

**Permissões e plataformas.** Exige libpcap e `CAP_NET_RAW` (ou root). Validado em
Linux. Os nomes de biblioteca de macOS e Npcap são tentados, mas **não foram
testados**.

## Arquivos e exportação

- **PCAP:** as duas ordens de bytes, micro e nanossegundos.
- **PCAPNG:** SHB, IDB, EPB, SPB, NRB, ISB, DSB e blocos personalizados ou
  desconhecidos (contados). Várias seções e interfaces, com resolução e deslocamento
  de tempo próprios; comentários e estatísticas.
- `stats`, `timeline`, `save` e `monitor` leem sob demanda. Os demais carregam a
  captura na memória.
- `save` escolhe o formato pela extensão. PCAP não representa vários enlaces,
  comentários nem interfaces; nesse caso use PCAPNG. A saída tem permissão 0600,
  não sobrescreve sem `--overwrite` e é apagada se a gravação falhar.
- Chaves de sessão embutidas (DSB) nunca são impressas e só são copiadas com
  `--include-secrets`.
- Todo CSV neutraliza células que uma planilha executaria como fórmula.

## Reassembly TCP

```bash
python3 main.py traffic follow captura.pcap                       # resumo por stream
python3 main.py traffic follow captura.pcap --stream 3 --view hex # conteúdo com proveniência
python3 main.py traffic follow captura.pcap --contains senha --view ascii --direction client
python3 main.py traffic follow captura.pcap --save-raw saida/s    # bytes puros por sentido
python3 main.py traffic follow captura.pcap --format json --view hex
```

**Sessões.** Um SYN com ISN diferente na mesma 4-tupla abre outra sessão. SYN
retransmitido e SYN capturado depois do SYN-ACK continuam na mesma. Sem
handshake, os papéis cliente/servidor são inferidos, e `role_source` informa como.

**Sequência.** Cada sentido usa inteiros absolutos, então o wraparound de 32
bits e streams acima de 4 GiB não são casos especiais.

**Sobreposição.** Bytes iguais são reenvio. Bytes diferentes geram
`overlap_conflicts`, com as duas versões. `--overlap-policy first|last` define
qual fica no stream; sistemas operacionais divergem nisso, então um conflito
significa que a captura não determina o que a aplicação recebeu.

**Lacunas.** Nunca são preenchidas. A causa descreve a evidência disponível:

| `cause` | Significado |
|---|---|
| `snaplen_truncated` | O pacote foi capturado, mas cortado |
| `acked_not_captured` | O receptor confirmou (ACK/SACK): a perda foi da captura |
| `not_observed` | Não há evidência de onde os bytes se perderam |

**Confiança.** `high`: do SYN ao FIN, sem lacunas nem conflitos. `medium`: sem
lacunas, mas início ou fim não capturados. `low`: há lacuna, conflito ou dados
após o FIN. Os motivos vêm em `confidence_reasons`.

**Proveniência.** Cada trecho traz `packet_index`, `timestamp`, `seq`,
`stream_offset`, `segment_offset`, `state` e os fragmentos IP de origem.

**Eventos.** `retransmission`, `fast_retransmission`, `spurious_retransmission`,
`out_of_order`, `duplicate_ack`, `duplicate_sack`, `previous_segment_not_captured`,
`acked_unseen_segment`, `zero_window`, `zero_window_probe`, `window_update`,
`window_full`, `out_of_window`, `keep_alive`, `keep_alive_ack`,
`overlap_conflict` e `fin_mismatch`.

**Filtros.** `--host`, `--port`, `--contains` e `--filter` escolhem conexões
inteiras depois da remontagem. Em `follow`, `--bpf` é diferente: restringe os
pacotes de entrada, e um filtro que descarte parte da conexão produz lacunas.

### Limites

- `follow` mantém tudo em memória; o consumo está no benchmark.
- `--verify-checksums` rejeita pacotes válidos quando a placa calcula o checksum
  (offload); por isso é opcional. Ele força o caminho Python.

## BPF

A linguagem é a de `pcap-filter(7)`, compilada pela libpcap; não há simulação.

```bash
python3 main.py traffic read captura.pcap --bpf 'tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn'
python3 main.py traffic bpf 'tcp port 443' --file captura.pcap    # valida, desmonta e conta
python3 main.py traffic bpf 'ip host 10.0.0.1' --linktype RAW --format json
sudo python3 main.py traffic live --interface eth0 --bpf 'udp port 53' \
    --snaplen 256 --buffer-size 16777216 --output dns.pcap
```

- **Offline:** o filtro roda sobre os pacotes já lidos. Índices, interface e tempo
  são os do arquivo original.
- **PCAPNG com enlaces mistos:** um programa por linktype.
- **Ao vivo:** o filtro roda no kernel. O manifesto separa `dropped_by_kernel` e
  `dropped_by_interface`, que são perdas locais da captura, não da rede.
- **Erros:** expressão inválida ou libpcap ausente retornam código 2.

Cuidados com a própria linguagem:

- `tcp port 80` **não** casa quadros com VLAN. Use `tcp port 80 or (vlan and tcp port 80)`.
- `tcp[...]` só funciona em IPv4.
- `host nome.exemplo` faz consulta DNS. Use endereços em análise passiva.
- `--interface any` grava Linux cooked (SLL), não Ethernet.

## Componente nativo

```bash
make -C native            # compila; sem ele tudo funciona em Python
make -C native sanitize   # fuzzing com AddressSanitizer e UBSan
make -C native valgrind   # fuzzing sob Valgrind
```

- Todo buffer pertence ao Python; o C não retém ponteiros nem tem estado global.
- O C só trata Ethernet/IPv4/TCP bem formado e sem fragmentação. O resto volta ao
  Python, que é a única autoridade sobre entradas incomuns.
- `ns_abi_version` evita usar uma `.so` antiga: se a versão não bater, usa-se Python.

## Benchmark

```bash
python3 benchmarks/traffic_benchmark.py --live --output docs/benchmarks/traffic_baseline
python3 benchmarks/traffic_benchmark.py --scenario degraded --operation reassemble_hybrid
```

O método está no cabeçalho do script e os resultados em
[benchmarks/traffic_baseline.md](benchmarks/traffic_baseline.md).

Conclusões, em um i5-2400S com Python 3.12 e 7 repetições:

- **C em lote compensa; C por pacote, não.** O híbrido extrai segmentos 1,7–2,7×
  mais rápido que Python. Uma chamada ctypes por pacote é mais lenta que Python
  puro (0,57–0,68×), mesmo fazendo menos trabalho.
- **O C já não é o gargalo.** Isolado, ele custa cerca de 0,03–0,10 µs por pacote;
  o restante é criar objetos Python. No reassembly completo o ganho é de 1,2–1,4×.
- **BPF é 10–21× mais rápido** que o filtro equivalente em Python.
- **Escala:** de 19,5 mil para 195 mil pacotes, o custo por pacote do reassembly
  híbrido sobe de 16,9 para 20,5 µs. A memória cresce com a captura: 565 MiB de
  RSS para um arquivo de 202 MB.
- **Captura ao vivo:** sem perda até cerca de 50 mil pps, limite do emissor de
  teste. Com buffer de 64 KiB houve perda, visível no contador do kernel.

O tempo do tshark serve de ordem de grandeza: ele disseca todos os protocolos, um
trabalho maior que o de `traffic follow`.

## Validação

| Verificação | Referência |
|---|---|
| Bytes remontados | SHA-256 do que as aplicações enviaram, em TCP real com perda, duplicação e reordenação |
| Follow Stream | `tshark -z follow,tcp,raw` |
| Eventos TCP | `tcp.analysis.*` do tshark |
| Bytecode BPF e pacotes selecionados | `tcpdump -ddd` e `tcpdump -r -w` |
| Python × C | 20.000 pacotes mutados com resultado idêntico |
| Memória do C | ASan + UBSan, 2 milhões de iterações; Valgrind, 100 mil, sem erros nem vazamentos |
| Campos IP, TCP e UDP de cada pacote | tshark, em quatro capturas |
| Mensagens DNS, HTTP e TLS; alertas | tshark e registro dos próprios clientes |
| Corpos HTTP | SHA-256 do que o cliente recebeu |
| Versão, retomada e sucesso do TLS | OpenSSL, nos dois extremos da conexão |
| Pacotes e bytes por fluxo | `tcp.stream` e `udp.stream` do tshark |
| Arquivos gravados por `save` | Relidos pelo tshark com campos idênticos |
| Dissectors Python | Fuzzing com 480 mil entradas mutadas |
| Pipeline contínuo | Tráfego real em namespace isolado e teste de duração |
| Captura ao vivo | Namespace de rede isolado, com sequência conferida |

Divergência conhecida em relação ao tshark: quando **ACKs** chegam fora de ordem,
o rótulo de alguns eventos difere. O tshark compara com o último ACK visto; aqui
usa-se o maior ACK cumulativo. O conjunto de segmentos reenviados ou
reordenados é o mesmo, e sem ACKs reordenados todos os rótulos comparados coincidem.

## Segurança e privacidade

- Capture apenas redes em que você tem autorização.
- `app`, `follow`, `export` e as capturas salvas contêm dados de terceiros: nomes
  consultados, caminhos, cabeçalhos e cookies. Trate-os como sensíveis.
- Nada é enviado à rede: a análise é passiva e não resolve nomes. A exceção é BPF
  com `host nome.exemplo`, que a própria libpcap resolve.
- Textos vindos da rede têm caracteres de controle removidos antes do terminal.

## Estado das funcionalidades

Situação frente ao `AGENTS.md`. Isto **não** é equivalência com o Wireshark.

| § | Área | Estado |
|---|---|---|
| 2 | Python + C via ctypes, com fallback | Implementado: C só na extração TCP, onde compensa |
| 3 | Captura contínua, filas, perdas, limites | Implementado em Linux; outras plataformas sem teste |
| 4 | Enlace, rede e transporte | Implementado, com limites em SCTP (sem CRC32c nem associações) e MLD |
| 5.1 | DNS | Implementado |
| 5.2 | HTTP | HTTP/1.x implementado; HTTP/2 só identificado; corpos comprimidos não são expandidos |
| 5.3 | TLS | Parte visível implementada; **sem descriptografia** |
| 5.4 | DHCP, SSH, FTP, SMTP, IMAP, POP3, SNMP, SMB, Kerberos, LDAP, MQTT, WebSocket, QUIC | Não implementado; NTP só como plugin de exemplo |
| 5.5 | Plugins de dissector | Implementado |
| 6 | Reassembly e Follow Stream | Implementado |
| 7 | PCAP e PCAPNG | Implementado |
| 8.1 | BPF | Implementado |
| 8.2 | Linguagem de display filters | **Não implementada**; `--filter` aceita tokens simples |
| 8.3 | Filtros de análise | Parcial: `--rule` e severidade mínima, sem linguagem |
| 9 | Diagnóstico baseado em evidências | Implementado |
| 10 | Análise temporal | Implementado; anomalia de tempo é por limiar, sem linha de base |
| 11 | Fluxos e agregações | Implementado |
| 12 | Contexto e topologia de comunicação | **Não implementado**; há agregação por host e serviço |
| 13 | Correlação de eventos em tempo real | **Não implementada**; `monitor` agrega achados iguais, sem correlacionar regras |
| 14 | TUI, comparação de fluxos | **Não implementado**; tudo está na CLI |
| 15 | Exportação | Implementado |
| 16 | Sanitizers, Valgrind, fuzzing | Implementado |
| 17 | Benchmark | Implementado |
| 18 | Diferencial com tshark | Implementado para IP, TCP, UDP, DNS, HTTP, TLS e fluxos; ICMP, ARP, NDP e SCTP só têm testes próprios |
