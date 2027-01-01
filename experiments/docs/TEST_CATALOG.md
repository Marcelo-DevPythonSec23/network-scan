# Catálogo dos 400 casos

Gerado por `python3 -m experiments.build_catalog`; não editar à mão.

**Estado: implementados e executados.** Ver `experiments/README.md` para o status da campanha mais recente e `experiments/results/reports/` para os relatórios gerados.

## Operações e fronteiras de medição

| Operação | Alvo | Dentro do cronômetro |
|---|---|---|
| `pcap.read` | `traffic.pcap:read_capture` | abrir e carregar o arquivo inteiro (inclui E/S) |
| `pcap.stream` | `traffic.pcap:CaptureReader` | iterar o arquivo sem reter pacotes (inclui E/S) |
| `segments.extract` | `traffic.segments:iter_tcp_segments` | extrair segmentos de pacotes já em memória |
| `native.parse_batch` | `traffic.native_fast:parse_tcp_batch` | um lote de quadros já em memória |
| `reassembly.run` | `traffic.reassembly:reassemble_tcp` | remontar pacotes já em memória |
| `reassembly.feed` | `traffic.reassembly:TcpReassembler` | uma chamada de feed por segmento |
| `flows.build` | `traffic.flows:build_flows` | construir fluxos de pacotes em memória |
| `flows.aggregate` | `traffic.flows:aggregate_flows` | agregar fluxos já construídos |
| `dissect.packets` | `traffic.dissect.engine:DissectionEngine` | dissecar pacotes em memória |
| `dissect.stream` | `traffic.dissect.engine:DissectionEngine` | dissecar streams já remontados |
| `analyze.capture` | `traffic.analysis:analyze_capture` | análise completa de pacotes em memória |
| `analyze.incremental` | `traffic.analysis:TrafficAnalyzer` | feed por pacote e finish |
| `diagnostics.evaluate` | `traffic.diagnostics:Diagnostics` | aplicar regras a streams/transações já prontos |
| `report.build` | `reporting.report:build_traffic_report` | montar o dicionário do relatório |
| `report.render` | `reporting.report:generate_traffic_report` | serializar relatório já montado |
| `csv.render` | `reporting.csv_safe:csv_text` | serializar linhas já em memória |
| `capture.write` | `traffic.writer:make_writer traffic.writer:open_exclusive` | gravar pacotes em arquivo (inclui E/S) |
| `filters.apply` | `traffic.filters:apply_filters` | filtrar pacotes em memória |
| `pipeline.replay` | `traffic.pipeline:CapturePipeline traffic.pipeline:FileSource` | run() completo a partir de arquivo |
| `pipeline.live` | `traffic.pipeline:CapturePipeline traffic.pipeline:LiveSource traffic.libpcap_backend:LiveCapture` | do envio controlado ao fim do run(); loopback em namespace isolado |
| `cli.monitor` | `main:main` | processo completo 'traffic monitor --read' (inclui partida do interpretador) |
| `config.parse` | `traffic.config:parse_config traffic.config:load_config` | validar a configuração |
| `plugin.load` | `traffic.dissect.registry:Registry` | carregar um arquivo de plugin |
| `pre.scaler` | `preprocessing.base:create` | ajustar ou aplicar um único algoritmo |
| `pre.fit` | `preprocessing.pipeline:Pipeline` | Pipeline.fit/partial_fit sobre registros em memória |
| `pre.transform` | `preprocessing.pipeline:Pipeline` | Pipeline.transform sobre registros em memória |
| `pre.inverse` | `preprocessing.pipeline:Pipeline` | inverse_record sobre registros já transformados |
| `pre.serialize` | `preprocessing.serialization:write_pipeline preprocessing.serialization:load_pipeline` | serializar ou carregar um pipeline ajustado |
| `pre.records` | `preprocessing.records:jsonl_records preprocessing.records:flow_records` | converter a entrada em registros |

## Geradores de entrada

| Gerador | Gabarito | Descrição |
|---|---|---|
| `tcp_bulk` | flows, packets, payload_bytes, tcp_segments | conexões TCP íntegras: handshake, dados servidor→cliente, encerramento |
| `tcp_impaired` | flows, packets, tcp_segments | tcp_bulk com reenvios, reordenação e perdas em posições sorteadas |
| `udp_datagrams` | flows, packets | datagramas UDP sem protocolo de aplicação |
| `dns_exchanges` | dns_transactions, packets | pares consulta/resposta DNS |
| `http_exchanges` | flows, http_transactions, packets | requisições e respostas HTTP/1.1 |
| `tls_handshakes` | flows, packets, tls_sessions | handshakes TLS em texto claro até a cifragem |
| `mixed_traffic` | packets, tcp_segments | mistura de protocolos em proporções fixas |
| `many_hosts` | flows, hosts, packets | muitos endereços distintos |
| `protocol_diversity` | packets, protocols | N protocolos distintos em partes iguais |
| `event_rich` | expected_findings, flows, packets | conexões em que uma fração fixa contém uma anomalia construída |
| `records` | records | valores numéricos sintéticos por campo |
| `pipeline_spec` | fields, records | registros mais especificação de pipeline |
| `values` | expected | vetor pequeno escrito à mão com resultado calculado à parte |
| `rule_scenario` | expected_rule | par de capturas construído a partir da semântica do protocolo: com e sem a condição |
| `fault_input` | locator | entrada com um defeito injetado em local conhecido |
| `broken_capture` | valid_packets | captura com um defeito estrutural |
| `broken_packet` | packets | quadro malformado entre pacotes válidos |
| `environment_fault` | expected | falha controlada de arquivo, limite ou interrupção |
| `live_stream` | sent | tráfego numerado, emitido no loopback de um namespace isolado |
| `report_input` | findings, flows | resultado de análise com tamanhos fixos |

## THR — Vazão

### THR-001 — leitura PCAP: carga completa

- **Objetivo:** caracterizar a vazão desta operação sob uma carga definida
- **Método:** `pcap.read` sobre `tcp_bulk`
- **Entrada:** `{"connections": 1, "segments": 20000, "payload": 1448, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"format": "pcap", "reader": "pcap.read"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** resultado correto segundo o gabarito; vazão é registrada, sem limiar de aprovação
- **Aceitação:** run.completed == true; output.digest_stable == true; output.packets == "fixture.packets"
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.packets_per_second, throughput.bytes_per_second
- **Timeout:** 300 s; **exige:** nada além do Python

### THR-002 — leitura PCAP: iteração sem retenção

- **Objetivo:** caracterizar a vazão desta operação sob uma carga definida
- **Método:** `pcap.stream` sobre `tcp_bulk`
- **Entrada:** `{"connections": 1, "segments": 20000, "payload": 1448, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"format": "pcap", "reader": "pcap.stream"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** resultado correto segundo o gabarito; vazão é registrada, sem limiar de aprovação
- **Aceitação:** run.completed == true; output.digest_stable == true; output.packets == "fixture.packets"
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.packets_per_second, throughput.bytes_per_second
- **Timeout:** 300 s; **exige:** nada além do Python

### THR-003 — leitura PCAPNG: carga completa

- **Objetivo:** caracterizar a vazão desta operação sob uma carga definida
- **Método:** `pcap.read` sobre `tcp_bulk`
- **Entrada:** `{"connections": 1, "segments": 20000, "payload": 1448, "ip_version": 4, "format": "pcapng"}`
- **Variáveis:** independentes `{"format": "pcapng", "reader": "pcap.read"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** resultado correto segundo o gabarito; vazão é registrada, sem limiar de aprovação
- **Aceitação:** run.completed == true; output.digest_stable == true; output.packets == "fixture.packets"
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.packets_per_second, throughput.bytes_per_second
- **Timeout:** 300 s; **exige:** nada além do Python

### THR-004 — leitura PCAPNG: iteração sem retenção

- **Objetivo:** caracterizar a vazão desta operação sob uma carga definida
- **Método:** `pcap.stream` sobre `tcp_bulk`
- **Entrada:** `{"connections": 1, "segments": 20000, "payload": 1448, "ip_version": 4, "format": "pcapng"}`
- **Variáveis:** independentes `{"format": "pcapng", "reader": "pcap.stream"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** resultado correto segundo o gabarito; vazão é registrada, sem limiar de aprovação
- **Aceitação:** run.completed == true; output.digest_stable == true; output.packets == "fixture.packets"
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.packets_per_second, throughput.bytes_per_second
- **Timeout:** 300 s; **exige:** nada além do Python

### THR-005 — extração TCP Python puro, IPv4

- **Objetivo:** caracterizar a vazão desta operação sob uma carga definida
- **Método:** `segments.extract` sobre `tcp_bulk`
- **Entrada:** `{"connections": 1, "segments": 20000, "payload": 1448, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"path": "python", "ip_version": 4}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** resultado correto segundo o gabarito; vazão é registrada, sem limiar de aprovação
- **Aceitação:** run.completed == true; output.digest_stable == true; output.tcp_segments == "fixture.tcp_segments"
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.packets_per_second, throughput.bytes_per_second
- **Timeout:** 300 s; **exige:** nada além do Python

### THR-006 — extração TCP híbrida (nativa habilitada), IPv4

- **Objetivo:** caracterizar a vazão desta operação sob uma carga definida
- **Método:** `segments.extract` sobre `tcp_bulk`
- **Entrada:** `{"connections": 1, "segments": 20000, "payload": 1448, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"path": "hybrid", "ip_version": 4}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** resultado correto segundo o gabarito; vazão é registrada, sem limiar de aprovação
- **Aceitação:** run.completed == true; output.digest_stable == true; output.tcp_segments == "fixture.tcp_segments"
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.packets_per_second, throughput.bytes_per_second
- **Timeout:** 300 s; **exige:** native

### THR-007 — extração TCP Python puro, IPv6

- **Objetivo:** caracterizar a vazão desta operação sob uma carga definida
- **Método:** `segments.extract` sobre `tcp_bulk`
- **Entrada:** `{"connections": 1, "segments": 20000, "payload": 1448, "ip_version": 6, "format": "pcap"}`
- **Variáveis:** independentes `{"path": "python", "ip_version": 6}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** resultado correto segundo o gabarito; vazão é registrada, sem limiar de aprovação
- **Aceitação:** run.completed == true; output.digest_stable == true; output.tcp_segments == "fixture.tcp_segments"
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.packets_per_second, throughput.bytes_per_second
- **Timeout:** 300 s; **exige:** nada além do Python

### THR-008 — extração TCP híbrida (nativa habilitada), IPv6

- **Objetivo:** caracterizar a vazão desta operação sob uma carga definida
- **Método:** `segments.extract` sobre `tcp_bulk`
- **Entrada:** `{"connections": 1, "segments": 20000, "payload": 1448, "ip_version": 6, "format": "pcap"}`
- **Variáveis:** independentes `{"path": "hybrid", "ip_version": 6}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** resultado correto segundo o gabarito; vazão é registrada, sem limiar de aprovação
- **Aceitação:** run.completed == true; output.digest_stable == true; output.tcp_segments == "fixture.tcp_segments"
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.packets_per_second, throughput.bytes_per_second
- **Timeout:** 300 s; **exige:** native

### THR-009 — parsing nativo em lotes de 1

- **Objetivo:** caracterizar a vazão desta operação sob uma carga definida
- **Método:** `native.parse_batch` sobre `tcp_bulk`
- **Entrada:** `{"connections": 1, "segments": 20000, "payload": 1448, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"batch_size": 1}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** resultado correto segundo o gabarito; vazão é registrada, sem limiar de aprovação
- **Aceitação:** run.completed == true; output.digest_stable == true; output.packets == "fixture.packets"
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.packets_per_second, throughput.bytes_per_second
- **Timeout:** 300 s; **exige:** native

### THR-010 — parsing nativo em lotes de 32

- **Objetivo:** caracterizar a vazão desta operação sob uma carga definida
- **Método:** `native.parse_batch` sobre `tcp_bulk`
- **Entrada:** `{"connections": 1, "segments": 20000, "payload": 1448, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"batch_size": 32}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** resultado correto segundo o gabarito; vazão é registrada, sem limiar de aprovação
- **Aceitação:** run.completed == true; output.digest_stable == true; output.packets == "fixture.packets"
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.packets_per_second, throughput.bytes_per_second
- **Timeout:** 300 s; **exige:** native

### THR-011 — parsing nativo em lotes de 256

- **Objetivo:** caracterizar a vazão desta operação sob uma carga definida
- **Método:** `native.parse_batch` sobre `tcp_bulk`
- **Entrada:** `{"connections": 1, "segments": 20000, "payload": 1448, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"batch_size": 256}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** resultado correto segundo o gabarito; vazão é registrada, sem limiar de aprovação
- **Aceitação:** run.completed == true; output.digest_stable == true; output.packets == "fixture.packets"
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.packets_per_second, throughput.bytes_per_second
- **Timeout:** 300 s; **exige:** native

### THR-012 — parsing nativo em lotes de 4096

- **Objetivo:** caracterizar a vazão desta operação sob uma carga definida
- **Método:** `native.parse_batch` sobre `tcp_bulk`
- **Entrada:** `{"connections": 1, "segments": 20000, "payload": 1448, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"batch_size": 4096}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** resultado correto segundo o gabarito; vazão é registrada, sem limiar de aprovação
- **Aceitação:** run.completed == true; output.digest_stable == true; output.packets == "fixture.packets"
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.packets_per_second, throughput.bytes_per_second
- **Timeout:** 300 s; **exige:** native

### THR-013 — análise completa com payload de 64 B

- **Objetivo:** caracterizar a vazão desta operação sob uma carga definida
- **Método:** `analyze.capture` sobre `tcp_bulk`
- **Entrada:** `{"connections": 1, "segments": 20000, "payload": 64, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"payload": 64}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** resultado correto segundo o gabarito; vazão é registrada, sem limiar de aprovação
- **Aceitação:** run.completed == true; output.digest_stable == true; output.tcp_segments == "fixture.tcp_segments"
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.packets_per_second, throughput.bytes_per_second
- **Timeout:** 300 s; **exige:** nada além do Python

### THR-014 — análise completa com payload de 512 B

- **Objetivo:** caracterizar a vazão desta operação sob uma carga definida
- **Método:** `analyze.capture` sobre `tcp_bulk`
- **Entrada:** `{"connections": 1, "segments": 20000, "payload": 512, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"payload": 512}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** resultado correto segundo o gabarito; vazão é registrada, sem limiar de aprovação
- **Aceitação:** run.completed == true; output.digest_stable == true; output.tcp_segments == "fixture.tcp_segments"
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.packets_per_second, throughput.bytes_per_second
- **Timeout:** 300 s; **exige:** nada além do Python

### THR-015 — análise completa com payload de 1448 B

- **Objetivo:** caracterizar a vazão desta operação sob uma carga definida
- **Método:** `analyze.capture` sobre `tcp_bulk`
- **Entrada:** `{"connections": 1, "segments": 20000, "payload": 1448, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"payload": 1448}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** resultado correto segundo o gabarito; vazão é registrada, sem limiar de aprovação
- **Aceitação:** run.completed == true; output.digest_stable == true; output.tcp_segments == "fixture.tcp_segments"
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.packets_per_second, throughput.bytes_per_second
- **Timeout:** 300 s; **exige:** nada além do Python

### THR-016 — análise completa de captura com 2000 segmentos

- **Objetivo:** caracterizar a vazão desta operação sob uma carga definida
- **Método:** `analyze.capture` sobre `tcp_bulk`
- **Entrada:** `{"connections": 1, "segments": 2000, "payload": 1448, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"segments": 2000}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** resultado correto segundo o gabarito; vazão é registrada, sem limiar de aprovação
- **Aceitação:** run.completed == true; output.digest_stable == true; output.tcp_segments == "fixture.tcp_segments"
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.packets_per_second, throughput.bytes_per_second
- **Timeout:** 300 s; **exige:** nada além do Python

### THR-017 — análise completa de captura com 20000 segmentos

- **Objetivo:** caracterizar a vazão desta operação sob uma carga definida
- **Método:** `analyze.capture` sobre `tcp_bulk`
- **Entrada:** `{"connections": 1, "segments": 20000, "payload": 1448, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"segments": 20000}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** resultado correto segundo o gabarito; vazão é registrada, sem limiar de aprovação
- **Aceitação:** run.completed == true; output.digest_stable == true; output.tcp_segments == "fixture.tcp_segments"
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.packets_per_second, throughput.bytes_per_second
- **Timeout:** 300 s; **exige:** nada além do Python

### THR-018 — análise completa de captura com 100000 segmentos

- **Objetivo:** caracterizar a vazão desta operação sob uma carga definida
- **Método:** `analyze.capture` sobre `tcp_bulk`
- **Entrada:** `{"connections": 1, "segments": 100000, "payload": 1448, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"segments": 100000}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** resultado correto segundo o gabarito; vazão é registrada, sem limiar de aprovação
- **Aceitação:** run.completed == true; output.digest_stable == true; output.tcp_segments == "fixture.tcp_segments"
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.packets_per_second, throughput.bytes_per_second
- **Timeout:** 300 s; **exige:** nada além do Python

### THR-019 — análise completa com 10 conexões

- **Objetivo:** caracterizar a vazão desta operação sob uma carga definida
- **Método:** `analyze.capture` sobre `tcp_bulk`
- **Entrada:** `{"connections": 10, "segments": 2000, "payload": 1448, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"connections": 10}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** resultado correto segundo o gabarito; vazão é registrada, sem limiar de aprovação
- **Aceitação:** run.completed == true; output.digest_stable == true; output.flows == "fixture.flows"
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.packets_per_second, throughput.bytes_per_second
- **Timeout:** 300 s; **exige:** nada além do Python

### THR-020 — análise completa com 500 conexões

- **Objetivo:** caracterizar a vazão desta operação sob uma carga definida
- **Método:** `analyze.capture` sobre `tcp_bulk`
- **Entrada:** `{"connections": 500, "segments": 40, "payload": 1448, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"connections": 500}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** resultado correto segundo o gabarito; vazão é registrada, sem limiar de aprovação
- **Aceitação:** run.completed == true; output.digest_stable == true; output.flows == "fixture.flows"
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.packets_per_second, throughput.bytes_per_second
- **Timeout:** 300 s; **exige:** nada além do Python

### THR-021 — análise completa com 5000 conexões

- **Objetivo:** caracterizar a vazão desta operação sob uma carga definida
- **Método:** `analyze.capture` sobre `tcp_bulk`
- **Entrada:** `{"connections": 5000, "segments": 4, "payload": 1448, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"connections": 5000}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** resultado correto segundo o gabarito; vazão é registrada, sem limiar de aprovação
- **Aceitação:** run.completed == true; output.digest_stable == true; output.flows == "fixture.flows"
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.packets_per_second, throughput.bytes_per_second
- **Timeout:** 300 s; **exige:** nada além do Python

### THR-022 — análise completa, mistura: predomínio TCP

- **Objetivo:** caracterizar a vazão desta operação sob uma carga definida
- **Método:** `analyze.capture` sobre `mixed_traffic`
- **Entrada:** `{"packets": 40000, "tcp_pct": 90, "udp_pct": 10, "arp_pct": 0, "vlan_pct": 0}`
- **Variáveis:** independentes `{"mix": "predomínio TCP"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** resultado correto segundo o gabarito; vazão é registrada, sem limiar de aprovação
- **Aceitação:** run.completed == true; output.digest_stable == true; output.packets == "fixture.packets"
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.packets_per_second, throughput.bytes_per_second
- **Timeout:** 300 s; **exige:** nada além do Python

### THR-023 — análise completa, mistura: predomínio UDP

- **Objetivo:** caracterizar a vazão desta operação sob uma carga definida
- **Método:** `analyze.capture` sobre `mixed_traffic`
- **Entrada:** `{"packets": 40000, "tcp_pct": 10, "udp_pct": 90, "arp_pct": 0, "vlan_pct": 0}`
- **Variáveis:** independentes `{"mix": "predomínio UDP"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** resultado correto segundo o gabarito; vazão é registrada, sem limiar de aprovação
- **Aceitação:** run.completed == true; output.digest_stable == true; output.packets == "fixture.packets"
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.packets_per_second, throughput.bytes_per_second
- **Timeout:** 300 s; **exige:** nada além do Python

### THR-024 — análise completa, mistura: 50% com VLAN

- **Objetivo:** caracterizar a vazão desta operação sob uma carga definida
- **Método:** `analyze.capture` sobre `mixed_traffic`
- **Entrada:** `{"packets": 40000, "tcp_pct": 25, "udp_pct": 25, "arp_pct": 0, "vlan_pct": 50}`
- **Variáveis:** independentes `{"mix": "50% com VLAN"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** resultado correto segundo o gabarito; vazão é registrada, sem limiar de aprovação
- **Aceitação:** run.completed == true; output.digest_stable == true; output.packets == "fixture.packets"
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.packets_per_second, throughput.bytes_per_second
- **Timeout:** 300 s; **exige:** nada além do Python

### THR-025 — análise de datagramas UDP IPv4

- **Objetivo:** caracterizar a vazão desta operação sob uma carga definida
- **Método:** `analyze.capture` sobre `udp_datagrams`
- **Entrada:** `{"datagrams": 30000, "payload": 200, "flows": 100, "ip_version": 4}`
- **Variáveis:** independentes `{"protocol": "udp", "ip_version": 4}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** resultado correto segundo o gabarito; vazão é registrada, sem limiar de aprovação
- **Aceitação:** run.completed == true; output.digest_stable == true; output.flows == "fixture.flows"
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.packets_per_second, throughput.bytes_per_second
- **Timeout:** 300 s; **exige:** nada além do Python

### THR-026 — dissecação pacote a pacote, UDP IPv4

- **Objetivo:** caracterizar a vazão desta operação sob uma carga definida
- **Método:** `dissect.packets` sobre `udp_datagrams`
- **Entrada:** `{"datagrams": 30000, "payload": 200, "flows": 100, "ip_version": 4}`
- **Variáveis:** independentes `{"protocol": "udp", "ip_version": 4}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** resultado correto segundo o gabarito; vazão é registrada, sem limiar de aprovação
- **Aceitação:** run.completed == true; output.digest_stable == true; output.packets == "fixture.packets"
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.packets_per_second, throughput.bytes_per_second
- **Timeout:** 300 s; **exige:** nada além do Python

### THR-027 — análise de datagramas UDP IPv6

- **Objetivo:** caracterizar a vazão desta operação sob uma carga definida
- **Método:** `analyze.capture` sobre `udp_datagrams`
- **Entrada:** `{"datagrams": 30000, "payload": 200, "flows": 100, "ip_version": 6}`
- **Variáveis:** independentes `{"protocol": "udp", "ip_version": 6}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** resultado correto segundo o gabarito; vazão é registrada, sem limiar de aprovação
- **Aceitação:** run.completed == true; output.digest_stable == true; output.flows == "fixture.flows"
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.packets_per_second, throughput.bytes_per_second
- **Timeout:** 300 s; **exige:** nada além do Python

### THR-028 — dissecação pacote a pacote, UDP IPv6

- **Objetivo:** caracterizar a vazão desta operação sob uma carga definida
- **Método:** `dissect.packets` sobre `udp_datagrams`
- **Entrada:** `{"datagrams": 30000, "payload": 200, "flows": 100, "ip_version": 6}`
- **Variáveis:** independentes `{"protocol": "udp", "ip_version": 6}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** resultado correto segundo o gabarito; vazão é registrada, sem limiar de aprovação
- **Aceitação:** run.completed == true; output.digest_stable == true; output.packets == "fixture.packets"
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.packets_per_second, throughput.bytes_per_second
- **Timeout:** 300 s; **exige:** nada além do Python

### THR-029 — dissecação e correlação DNS sobre UDP

- **Objetivo:** caracterizar a vazão desta operação sob uma carga definida
- **Método:** `analyze.capture` sobre `dns_exchanges`
- **Entrada:** `{"transactions": 5000, "answers": 2, "transport": "udp"}`
- **Variáveis:** independentes `{"transport": "udp"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** resultado correto segundo o gabarito; vazão é registrada, sem limiar de aprovação
- **Aceitação:** run.completed == true; output.digest_stable == true; output.dns_transactions == "fixture.dns_transactions"
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.packets_per_second, throughput.bytes_per_second
- **Timeout:** 300 s; **exige:** nada além do Python

### THR-030 — dissecação e correlação DNS sobre TCP

- **Objetivo:** caracterizar a vazão desta operação sob uma carga definida
- **Método:** `analyze.capture` sobre `dns_exchanges`
- **Entrada:** `{"transactions": 5000, "answers": 2, "transport": "tcp"}`
- **Variáveis:** independentes `{"transport": "tcp"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** resultado correto segundo o gabarito; vazão é registrada, sem limiar de aprovação
- **Aceitação:** run.completed == true; output.digest_stable == true; output.dns_transactions == "fixture.dns_transactions"
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.packets_per_second, throughput.bytes_per_second
- **Timeout:** 300 s; **exige:** nada além do Python

### THR-031 — dissecação HTTP com content-length

- **Objetivo:** caracterizar a vazão desta operação sob uma carga definida
- **Método:** `analyze.capture` sobre `http_exchanges`
- **Entrada:** `{"connections": 200, "requests": 20, "body": 512, "framing": "content-length", "status": 200}`
- **Variáveis:** independentes `{"framing": "content-length"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** resultado correto segundo o gabarito; vazão é registrada, sem limiar de aprovação
- **Aceitação:** run.completed == true; output.digest_stable == true; output.http_transactions == "fixture.http_transactions"
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.packets_per_second, throughput.bytes_per_second
- **Timeout:** 300 s; **exige:** nada além do Python

### THR-032 — dissecação HTTP com chunked

- **Objetivo:** caracterizar a vazão desta operação sob uma carga definida
- **Método:** `analyze.capture` sobre `http_exchanges`
- **Entrada:** `{"connections": 200, "requests": 20, "body": 512, "framing": "chunked", "status": 200}`
- **Variáveis:** independentes `{"framing": "chunked"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** resultado correto segundo o gabarito; vazão é registrada, sem limiar de aprovação
- **Aceitação:** run.completed == true; output.digest_stable == true; output.http_transactions == "fixture.http_transactions"
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.packets_per_second, throughput.bytes_per_second
- **Timeout:** 300 s; **exige:** nada além do Python

### THR-033 — metadados TLS 1.2

- **Objetivo:** caracterizar a vazão desta operação sob uma carga definida
- **Método:** `analyze.capture` sobre `tls_handshakes`
- **Entrada:** `{"sessions": 2000, "version": "1.2", "extensions": "sni,alpn"}`
- **Variáveis:** independentes `{"tls_version": "1.2"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** resultado correto segundo o gabarito; vazão é registrada, sem limiar de aprovação
- **Aceitação:** run.completed == true; output.digest_stable == true; output.tls_sessions == "fixture.tls_sessions"
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.packets_per_second, throughput.bytes_per_second
- **Timeout:** 300 s; **exige:** nada além do Python

### THR-034 — metadados TLS 1.3

- **Objetivo:** caracterizar a vazão desta operação sob uma carga definida
- **Método:** `analyze.capture` sobre `tls_handshakes`
- **Entrada:** `{"sessions": 2000, "version": "1.3", "extensions": "sni,alpn"}`
- **Variáveis:** independentes `{"tls_version": "1.3"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** resultado correto segundo o gabarito; vazão é registrada, sem limiar de aprovação
- **Aceitação:** run.completed == true; output.digest_stable == true; output.tls_sessions == "fixture.tls_sessions"
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.packets_per_second, throughput.bytes_per_second
- **Timeout:** 300 s; **exige:** nada além do Python

### THR-035 — construção de fluxos TCP

- **Objetivo:** caracterizar a vazão desta operação sob uma carga definida
- **Método:** `flows.build` sobre `tcp_bulk`
- **Entrada:** `{"connections": 1000, "segments": 20, "payload": 1448, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"stage": "flows"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** resultado correto segundo o gabarito; vazão é registrada, sem limiar de aprovação
- **Aceitação:** run.completed == true; output.digest_stable == true; output.flows == "fixture.flows"
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.packets_per_second, throughput.bytes_per_second
- **Timeout:** 300 s; **exige:** nada além do Python

### THR-036 — agregação de fluxos por port

- **Objetivo:** caracterizar a vazão desta operação sob uma carga definida
- **Método:** `flows.aggregate` sobre `many_hosts`
- **Entrada:** `{"hosts": 2000, "flows_per_host": 5}`
- **Variáveis:** independentes `{"group_by": "port"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** resultado correto segundo o gabarito; vazão é registrada, sem limiar de aprovação
- **Aceitação:** run.completed == true; output.digest_stable == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second
- **Timeout:** 300 s; **exige:** nada além do Python

### THR-037 — agregação de fluxos por interval

- **Objetivo:** caracterizar a vazão desta operação sob uma carga definida
- **Método:** `flows.aggregate` sobre `many_hosts`
- **Entrada:** `{"hosts": 2000, "flows_per_host": 5}`
- **Variáveis:** independentes `{"group_by": "interval"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** resultado correto segundo o gabarito; vazão é registrada, sem limiar de aprovação
- **Aceitação:** run.completed == true; output.digest_stable == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second
- **Timeout:** 300 s; **exige:** nada além do Python

### THR-038 — avaliação das regras, sem anomalias

- **Objetivo:** caracterizar a vazão desta operação sob uma carga definida
- **Método:** `diagnostics.evaluate` sobre `event_rich`
- **Entrada:** `{"connections": 5000, "event_pct": 0}`
- **Variáveis:** independentes `{"event_pct": 0}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** resultado correto segundo o gabarito; vazão é registrada, sem limiar de aprovação
- **Aceitação:** run.completed == true; output.digest_stable == true; output.findings == "fixture.expected_findings"
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second
- **Timeout:** 300 s; **exige:** nada além do Python

### THR-039 — avaliação das regras, 50% das conexões anômalas

- **Objetivo:** caracterizar a vazão desta operação sob uma carga definida
- **Método:** `diagnostics.evaluate` sobre `event_rich`
- **Entrada:** `{"connections": 5000, "event_pct": 50}`
- **Variáveis:** independentes `{"event_pct": 50}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** resultado correto segundo o gabarito; vazão é registrada, sem limiar de aprovação
- **Aceitação:** run.completed == true; output.digest_stable == true; output.findings == "fixture.expected_findings"
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second
- **Timeout:** 300 s; **exige:** nada além do Python

### THR-040 — renderização de relatório JSON

- **Objetivo:** caracterizar a vazão desta operação sob uma carga definida
- **Método:** `report.render` sobre `report_input`
- **Entrada:** `{"findings": 5000, "flows": 10000}`
- **Variáveis:** independentes `{"output_format": "json"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** resultado correto segundo o gabarito; vazão é registrada, sem limiar de aprovação
- **Aceitação:** run.completed == true; output.digest_stable == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second, throughput.bytes_per_second
- **Timeout:** 300 s; **exige:** nada além do Python

### THR-041 — renderização de relatório CSV

- **Objetivo:** caracterizar a vazão desta operação sob uma carga definida
- **Método:** `report.render` sobre `report_input`
- **Entrada:** `{"findings": 5000, "flows": 10000}`
- **Variáveis:** independentes `{"output_format": "csv"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** resultado correto segundo o gabarito; vazão é registrada, sem limiar de aprovação
- **Aceitação:** run.completed == true; output.digest_stable == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second, throughput.bytes_per_second
- **Timeout:** 300 s; **exige:** nada além do Python

### THR-042 — renderização de relatório TEXT

- **Objetivo:** caracterizar a vazão desta operação sob uma carga definida
- **Método:** `report.render` sobre `report_input`
- **Entrada:** `{"findings": 5000, "flows": 10000}`
- **Variáveis:** independentes `{"output_format": "text"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** resultado correto segundo o gabarito; vazão é registrada, sem limiar de aprovação
- **Aceitação:** run.completed == true; output.digest_stable == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second, throughput.bytes_per_second
- **Timeout:** 300 s; **exige:** nada além do Python

### THR-043 — montagem do dicionário de relatório

- **Objetivo:** caracterizar a vazão desta operação sob uma carga definida
- **Método:** `report.build` sobre `report_input`
- **Entrada:** `{"findings": 5000, "flows": 10000}`
- **Variáveis:** independentes `{"stage": "build"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** resultado correto segundo o gabarito; vazão é registrada, sem limiar de aprovação
- **Aceitação:** run.completed == true; output.digest_stable == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second
- **Timeout:** 300 s; **exige:** nada além do Python

### THR-044 — gravação de captura PCAP

- **Objetivo:** caracterizar a vazão desta operação sob uma carga definida
- **Método:** `capture.write` sobre `tcp_bulk`
- **Entrada:** `{"connections": 1, "segments": 20000, "payload": 1448, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"write_format": "pcap"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** resultado correto segundo o gabarito; vazão é registrada, sem limiar de aprovação
- **Aceitação:** run.completed == true; output.digest_stable == true; output.packets == "fixture.packets"
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.packets_per_second, throughput.bytes_per_second
- **Timeout:** 300 s; **exige:** nada além do Python

### THR-045 — gravação de captura PCAPNG

- **Objetivo:** caracterizar a vazão desta operação sob uma carga definida
- **Método:** `capture.write` sobre `tcp_bulk`
- **Entrada:** `{"connections": 1, "segments": 20000, "payload": 1448, "ip_version": 4, "format": "pcapng"}`
- **Variáveis:** independentes `{"write_format": "pcapng"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** resultado correto segundo o gabarito; vazão é registrada, sem limiar de aprovação
- **Aceitação:** run.completed == true; output.digest_stable == true; output.packets == "fixture.packets"
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.packets_per_second, throughput.bytes_per_second
- **Timeout:** 300 s; **exige:** nada além do Python

### THR-046 — pipeline contínuo em replay de arquivo (modo block)

- **Objetivo:** caracterizar a vazão desta operação sob uma carga definida
- **Método:** `pipeline.replay` sobre `tcp_bulk`
- **Entrada:** `{"connections": 1, "segments": 20000, "payload": 1448, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"mode": "replay"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** resultado correto segundo o gabarito; vazão é registrada, sem limiar de aprovação
- **Aceitação:** run.completed == true; output.digest_stable == true; live.unaccounted == 0; live.dropped_queue == 0
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.packets_per_second, throughput.bytes_per_second
- **Timeout:** 300 s; **exige:** nada além do Python

### THR-047 — processo completo 'traffic monitor --read'

- **Objetivo:** caracterizar a vazão desta operação sob uma carga definida
- **Método:** `cli.monitor` sobre `tcp_bulk`
- **Entrada:** `{"connections": 1, "segments": 20000, "payload": 1448, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"mode": "process"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** resultado correto segundo o gabarito; vazão é registrada, sem limiar de aprovação
- **Aceitação:** run.completed == true; output.digest_stable == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.packets_per_second, throughput.bytes_per_second
- **Timeout:** 300 s; **exige:** nada além do Python

### THR-048 — análise completa de conexões TCP sobre IPv6

- **Objetivo:** caracterizar a vazão desta operação sob uma carga definida
- **Método:** `analyze.capture` sobre `tcp_bulk`
- **Entrada:** `{"connections": 1, "segments": 20000, "payload": 1448, "ip_version": 6, "format": "pcap"}`
- **Variáveis:** independentes `{"ip_version": 6}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** resultado correto segundo o gabarito; vazão é registrada, sem limiar de aprovação
- **Aceitação:** run.completed == true; output.digest_stable == true; output.tcp_segments == "fixture.tcp_segments"
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.packets_per_second, throughput.bytes_per_second
- **Timeout:** 300 s; **exige:** nada além do Python

### THR-049 — análise incremental, um feed por pacote

- **Objetivo:** caracterizar a vazão desta operação sob uma carga definida
- **Método:** `analyze.incremental` sobre `tcp_bulk`
- **Entrada:** `{"connections": 1, "segments": 20000, "payload": 1448, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"api": "incremental"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** resultado correto segundo o gabarito; vazão é registrada, sem limiar de aprovação
- **Aceitação:** run.completed == true; output.digest_stable == true; output.tcp_segments == "fixture.tcp_segments"
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.packets_per_second, throughput.bytes_per_second
- **Timeout:** 300 s; **exige:** nada além do Python

### THR-050 — serialização CSV de linhas (csv_text)

- **Objetivo:** caracterizar a vazão desta operação sob uma carga definida
- **Método:** `csv.render` sobre `report_input`
- **Entrada:** `{"findings": 50000, "flows": 50000}`
- **Variáveis:** independentes `{"stage": "csv_text"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** resultado correto segundo o gabarito; vazão é registrada, sem limiar de aprovação
- **Aceitação:** run.completed == true; output.digest_stable == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second, throughput.bytes_per_second
- **Timeout:** 300 s; **exige:** nada além do Python

## MEM — Memória

### MEM-001 — RSS de base: importação e leitura de captura mínima

- **Objetivo:** atribuir o consumo de memória a uma etapa e a uma variável
- **Método:** `pcap.read` sobre `tcp_bulk`
- **Entrada:** `{"connections": 1, "segments": 1, "payload": 1448, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"state": "baseline"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** operação concluída com todas as medidas de memória presentes
- **Aceitação:** run.completed == true
- **Medidas:** memory.rss_initial_bytes, memory.rss_peak_bytes, memory.rss_final_bytes
- **Timeout:** 600 s; **exige:** nada além do Python

### MEM-002 — RSS de base: análise de captura mínima

- **Objetivo:** atribuir o consumo de memória a uma etapa e a uma variável
- **Método:** `analyze.capture` sobre `tcp_bulk`
- **Entrada:** `{"connections": 1, "segments": 1, "payload": 1448, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"state": "baseline_analyze"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** operação concluída com todas as medidas de memória presentes
- **Aceitação:** run.completed == true
- **Medidas:** memory.rss_initial_bytes, memory.rss_peak_bytes, memory.rss_final_bytes
- **Timeout:** 600 s; **exige:** nada além do Python

### MEM-003 — memória da leitura PCAP (pcap.read), payload 64 B

- **Objetivo:** atribuir o consumo de memória a uma etapa e a uma variável
- **Método:** `pcap.read` sobre `tcp_bulk`
- **Entrada:** `{"connections": 1, "segments": 20000, "payload": 64, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"format": "pcap", "reader": "pcap.read", "payload": 64}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** operação concluída com todas as medidas de memória presentes
- **Aceitação:** run.completed == true; output.packets == "fixture.packets"
- **Medidas:** memory.rss_initial_bytes, memory.rss_peak_bytes, memory.rss_final_bytes, memory.python_peak_bytes
- **Timeout:** 600 s; **exige:** nada além do Python

### MEM-004 — memória da leitura PCAP (pcap.read), payload 1448 B

- **Objetivo:** atribuir o consumo de memória a uma etapa e a uma variável
- **Método:** `pcap.read` sobre `tcp_bulk`
- **Entrada:** `{"connections": 1, "segments": 20000, "payload": 1448, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"format": "pcap", "reader": "pcap.read", "payload": 1448}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** operação concluída com todas as medidas de memória presentes
- **Aceitação:** run.completed == true; output.packets == "fixture.packets"
- **Medidas:** memory.rss_initial_bytes, memory.rss_peak_bytes, memory.rss_final_bytes, memory.python_peak_bytes
- **Timeout:** 600 s; **exige:** nada além do Python

### MEM-005 — memória da leitura PCAP (pcap.stream), payload 64 B

- **Objetivo:** atribuir o consumo de memória a uma etapa e a uma variável
- **Método:** `pcap.stream` sobre `tcp_bulk`
- **Entrada:** `{"connections": 1, "segments": 20000, "payload": 64, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"format": "pcap", "reader": "pcap.stream", "payload": 64}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** operação concluída com todas as medidas de memória presentes
- **Aceitação:** run.completed == true; output.packets == "fixture.packets"
- **Medidas:** memory.rss_initial_bytes, memory.rss_peak_bytes, memory.rss_final_bytes, memory.python_peak_bytes
- **Timeout:** 600 s; **exige:** nada além do Python

### MEM-006 — memória da leitura PCAP (pcap.stream), payload 1448 B

- **Objetivo:** atribuir o consumo de memória a uma etapa e a uma variável
- **Método:** `pcap.stream` sobre `tcp_bulk`
- **Entrada:** `{"connections": 1, "segments": 20000, "payload": 1448, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"format": "pcap", "reader": "pcap.stream", "payload": 1448}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** operação concluída com todas as medidas de memória presentes
- **Aceitação:** run.completed == true; output.packets == "fixture.packets"
- **Medidas:** memory.rss_initial_bytes, memory.rss_peak_bytes, memory.rss_final_bytes, memory.python_peak_bytes
- **Timeout:** 600 s; **exige:** nada além do Python

### MEM-007 — memória da leitura PCAPNG (pcap.read), payload 64 B

- **Objetivo:** atribuir o consumo de memória a uma etapa e a uma variável
- **Método:** `pcap.read` sobre `tcp_bulk`
- **Entrada:** `{"connections": 1, "segments": 20000, "payload": 64, "ip_version": 4, "format": "pcapng"}`
- **Variáveis:** independentes `{"format": "pcapng", "reader": "pcap.read", "payload": 64}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** operação concluída com todas as medidas de memória presentes
- **Aceitação:** run.completed == true; output.packets == "fixture.packets"
- **Medidas:** memory.rss_initial_bytes, memory.rss_peak_bytes, memory.rss_final_bytes, memory.python_peak_bytes
- **Timeout:** 600 s; **exige:** nada além do Python

### MEM-008 — memória da leitura PCAPNG (pcap.read), payload 1448 B

- **Objetivo:** atribuir o consumo de memória a uma etapa e a uma variável
- **Método:** `pcap.read` sobre `tcp_bulk`
- **Entrada:** `{"connections": 1, "segments": 20000, "payload": 1448, "ip_version": 4, "format": "pcapng"}`
- **Variáveis:** independentes `{"format": "pcapng", "reader": "pcap.read", "payload": 1448}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** operação concluída com todas as medidas de memória presentes
- **Aceitação:** run.completed == true; output.packets == "fixture.packets"
- **Medidas:** memory.rss_initial_bytes, memory.rss_peak_bytes, memory.rss_final_bytes, memory.python_peak_bytes
- **Timeout:** 600 s; **exige:** nada além do Python

### MEM-009 — memória da leitura PCAPNG (pcap.stream), payload 64 B

- **Objetivo:** atribuir o consumo de memória a uma etapa e a uma variável
- **Método:** `pcap.stream` sobre `tcp_bulk`
- **Entrada:** `{"connections": 1, "segments": 20000, "payload": 64, "ip_version": 4, "format": "pcapng"}`
- **Variáveis:** independentes `{"format": "pcapng", "reader": "pcap.stream", "payload": 64}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** operação concluída com todas as medidas de memória presentes
- **Aceitação:** run.completed == true; output.packets == "fixture.packets"
- **Medidas:** memory.rss_initial_bytes, memory.rss_peak_bytes, memory.rss_final_bytes, memory.python_peak_bytes
- **Timeout:** 600 s; **exige:** nada além do Python

### MEM-010 — memória da leitura PCAPNG (pcap.stream), payload 1448 B

- **Objetivo:** atribuir o consumo de memória a uma etapa e a uma variável
- **Método:** `pcap.stream` sobre `tcp_bulk`
- **Entrada:** `{"connections": 1, "segments": 20000, "payload": 1448, "ip_version": 4, "format": "pcapng"}`
- **Variáveis:** independentes `{"format": "pcapng", "reader": "pcap.stream", "payload": 1448}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** operação concluída com todas as medidas de memória presentes
- **Aceitação:** run.completed == true; output.packets == "fixture.packets"
- **Medidas:** memory.rss_initial_bytes, memory.rss_peak_bytes, memory.rss_final_bytes, memory.python_peak_bytes
- **Timeout:** 600 s; **exige:** nada além do Python

### MEM-011 — crescimento de memória por pacote

- **Objetivo:** atribuir o consumo de memória a uma etapa e a uma variável
- **Método:** `analyze.incremental` sobre `tcp_bulk`
- **Entrada:** `{"connections": 1, "segments": 100000, "payload": 1448, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"unit": "pacote"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** operação concluída com todas as medidas de memória presentes
- **Aceitação:** run.completed == true
- **Medidas:** memory.rss_initial_bytes, memory.rss_peak_bytes, memory.rss_final_bytes, memory.python_peak_bytes, memory.growth_bytes_per_unit
- **Timeout:** 600 s; **exige:** nada além do Python

### MEM-012 — crescimento de memória por fluxo

- **Objetivo:** atribuir o consumo de memória a uma etapa e a uma variável
- **Método:** `flows.build` sobre `tcp_bulk`
- **Entrada:** `{"connections": 20000, "segments": 1, "payload": 1448, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"unit": "fluxo"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** operação concluída com todas as medidas de memória presentes
- **Aceitação:** run.completed == true
- **Medidas:** memory.rss_initial_bytes, memory.rss_peak_bytes, memory.rss_final_bytes, memory.python_peak_bytes, memory.growth_bytes_per_unit
- **Timeout:** 600 s; **exige:** nada além do Python

### MEM-013 — crescimento de memória por fluxo (análise completa)

- **Objetivo:** atribuir o consumo de memória a uma etapa e a uma variável
- **Método:** `analyze.capture` sobre `tcp_bulk`
- **Entrada:** `{"connections": 20000, "segments": 1, "payload": 1448, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"unit": "fluxo (análise completa)"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** operação concluída com todas as medidas de memória presentes
- **Aceitação:** run.completed == true
- **Medidas:** memory.rss_initial_bytes, memory.rss_peak_bytes, memory.rss_final_bytes, memory.python_peak_bytes, memory.growth_bytes_per_unit
- **Timeout:** 600 s; **exige:** nada além do Python

### MEM-014 — crescimento de memória por transação DNS

- **Objetivo:** atribuir o consumo de memória a uma etapa e a uma variável
- **Método:** `analyze.capture` sobre `dns_exchanges`
- **Entrada:** `{"transactions": 50000, "answers": 1, "transport": "udp"}`
- **Variáveis:** independentes `{"unit": "transação DNS"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** operação concluída com todas as medidas de memória presentes
- **Aceitação:** run.completed == true
- **Medidas:** memory.rss_initial_bytes, memory.rss_peak_bytes, memory.rss_final_bytes, memory.python_peak_bytes, memory.growth_bytes_per_unit
- **Timeout:** 600 s; **exige:** nada além do Python

### MEM-015 — crescimento de memória por transação HTTP

- **Objetivo:** atribuir o consumo de memória a uma etapa e a uma variável
- **Método:** `analyze.capture` sobre `http_exchanges`
- **Entrada:** `{"connections": 100, "requests": 500, "body": 100, "framing": "content-length", "status": 200}`
- **Variáveis:** independentes `{"unit": "transação HTTP"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** operação concluída com todas as medidas de memória presentes
- **Aceitação:** run.completed == true
- **Medidas:** memory.rss_initial_bytes, memory.rss_peak_bytes, memory.rss_final_bytes, memory.python_peak_bytes, memory.growth_bytes_per_unit
- **Timeout:** 600 s; **exige:** nada além do Python

### MEM-016 — crescimento de memória por sessão TLS

- **Objetivo:** atribuir o consumo de memória a uma etapa e a uma variável
- **Método:** `analyze.capture` sobre `tls_handshakes`
- **Entrada:** `{"sessions": 10000, "version": "1.3", "extensions": "sni"}`
- **Variáveis:** independentes `{"unit": "sessão TLS"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** operação concluída com todas as medidas de memória presentes
- **Aceitação:** run.completed == true
- **Medidas:** memory.rss_initial_bytes, memory.rss_peak_bytes, memory.rss_final_bytes, memory.python_peak_bytes, memory.growth_bytes_per_unit
- **Timeout:** 600 s; **exige:** nada além do Python

### MEM-017 — memória do reassembly: sem defeitos

- **Objetivo:** atribuir o consumo de memória a uma etapa e a uma variável
- **Método:** `reassembly.run` sobre `tcp_impaired`
- **Entrada:** `{"connections": 50, "segments": 1000, "retransmit_pct": 0, "reorder_pct": 0, "loss_pct": 0}`
- **Variáveis:** independentes `{"impairment": "sem defeitos"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** operação concluída com todas as medidas de memória presentes
- **Aceitação:** run.completed == true
- **Medidas:** memory.rss_initial_bytes, memory.rss_peak_bytes, memory.rss_final_bytes, memory.python_peak_bytes
- **Timeout:** 600 s; **exige:** nada além do Python

### MEM-018 — memória do reassembly: 10% reenvios

- **Objetivo:** atribuir o consumo de memória a uma etapa e a uma variável
- **Método:** `reassembly.run` sobre `tcp_impaired`
- **Entrada:** `{"connections": 50, "segments": 1000, "retransmit_pct": 10, "reorder_pct": 0, "loss_pct": 0}`
- **Variáveis:** independentes `{"impairment": "10% reenvios"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** operação concluída com todas as medidas de memória presentes
- **Aceitação:** run.completed == true
- **Medidas:** memory.rss_initial_bytes, memory.rss_peak_bytes, memory.rss_final_bytes, memory.python_peak_bytes
- **Timeout:** 600 s; **exige:** nada além do Python

### MEM-019 — memória do reassembly: 20% reordenação

- **Objetivo:** atribuir o consumo de memória a uma etapa e a uma variável
- **Método:** `reassembly.run` sobre `tcp_impaired`
- **Entrada:** `{"connections": 50, "segments": 1000, "retransmit_pct": 0, "reorder_pct": 20, "loss_pct": 0}`
- **Variáveis:** independentes `{"impairment": "20% reordenação"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** operação concluída com todas as medidas de memória presentes
- **Aceitação:** run.completed == true
- **Medidas:** memory.rss_initial_bytes, memory.rss_peak_bytes, memory.rss_final_bytes, memory.python_peak_bytes
- **Timeout:** 600 s; **exige:** nada além do Python

### MEM-020 — memória do reassembly: 1% perdas

- **Objetivo:** atribuir o consumo de memória a uma etapa e a uma variável
- **Método:** `reassembly.run` sobre `tcp_impaired`
- **Entrada:** `{"connections": 50, "segments": 1000, "retransmit_pct": 0, "reorder_pct": 0, "loss_pct": 1}`
- **Variáveis:** independentes `{"impairment": "1% perdas"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** operação concluída com todas as medidas de memória presentes
- **Aceitação:** run.completed == true
- **Medidas:** memory.rss_initial_bytes, memory.rss_peak_bytes, memory.rss_final_bytes, memory.python_peak_bytes
- **Timeout:** 600 s; **exige:** nada além do Python

### MEM-021 — memória do reassembly: stream único grande

- **Objetivo:** atribuir o consumo de memória a uma etapa e a uma variável
- **Método:** `reassembly.run` sobre `tcp_bulk`
- **Entrada:** `{"connections": 1, "segments": 100000, "payload": 1448, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"stream": "stream único grande"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** operação concluída com todas as medidas de memória presentes
- **Aceitação:** run.completed == true
- **Medidas:** memory.rss_initial_bytes, memory.rss_peak_bytes, memory.rss_final_bytes, memory.python_peak_bytes
- **Timeout:** 600 s; **exige:** nada além do Python

### MEM-022 — memória do reassembly: stream único pequeno

- **Objetivo:** atribuir o consumo de memória a uma etapa e a uma variável
- **Método:** `reassembly.run` sobre `tcp_bulk`
- **Entrada:** `{"connections": 1, "segments": 10000, "payload": 1448, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"stream": "stream único pequeno"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** operação concluída com todas as medidas de memória presentes
- **Aceitação:** run.completed == true
- **Medidas:** memory.rss_initial_bytes, memory.rss_peak_bytes, memory.rss_final_bytes, memory.python_peak_bytes
- **Timeout:** 600 s; **exige:** nada além do Python

### MEM-023 — memória da fila com capacidade 100 e consumidor lento

- **Objetivo:** atribuir o consumo de memória a uma etapa e a uma variável
- **Método:** `pipeline.replay` sobre `tcp_bulk`
- **Entrada:** `{"connections": 1, "segments": 20000, "payload": 1448, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"queue_packets": 100, "consumer_delay_us": 50}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** operação concluída com todas as medidas de memória presentes
- **Aceitação:** run.completed == true; live.queue_high_water <= 100
- **Medidas:** memory.rss_initial_bytes, memory.rss_peak_bytes, memory.rss_final_bytes
- **Timeout:** 600 s; **exige:** nada além do Python

### MEM-024 — memória da fila com capacidade 20000 e consumidor lento

- **Objetivo:** atribuir o consumo de memória a uma etapa e a uma variável
- **Método:** `pipeline.replay` sobre `tcp_bulk`
- **Entrada:** `{"connections": 1, "segments": 20000, "payload": 1448, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"queue_packets": 20000, "consumer_delay_us": 50}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** operação concluída com todas as medidas de memória presentes
- **Aceitação:** run.completed == true; live.queue_high_water <= 20000
- **Medidas:** memory.rss_initial_bytes, memory.rss_peak_bytes, memory.rss_final_bytes
- **Timeout:** 600 s; **exige:** nada além do Python

### MEM-025 — memória da fila com capacidade 100000 e consumidor lento

- **Objetivo:** atribuir o consumo de memória a uma etapa e a uma variável
- **Método:** `pipeline.replay` sobre `tcp_bulk`
- **Entrada:** `{"connections": 1, "segments": 20000, "payload": 1448, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"queue_packets": 100000, "consumer_delay_us": 50}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** operação concluída com todas as medidas de memória presentes
- **Aceitação:** run.completed == true; live.queue_high_water <= 100000
- **Medidas:** memory.rss_initial_bytes, memory.rss_peak_bytes, memory.rss_final_bytes
- **Timeout:** 600 s; **exige:** nada além do Python

### MEM-026 — captura contínua por 60 s: série temporal de RSS

- **Objetivo:** atribuir o consumo de memória a uma etapa e a uma variável
- **Método:** `pipeline.live` sobre `live_stream`
- **Entrada:** `{"rate_pps": 2000, "packets": 120000, "payload": 200, "flows": 100, "protocol": "udp", "pattern": "constant"}`
- **Variáveis:** independentes `{"duration_s": 60}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** operação concluída com todas as medidas de memória presentes
- **Aceitação:** run.completed == true
- **Medidas:** memory.rss_initial_bytes, memory.rss_peak_bytes, memory.rss_final_bytes, memory.python_peak_bytes, memory.growth_bytes_per_unit
- **Timeout:** 360 s; **exige:** libpcap, userns

### MEM-027 — captura contínua por 600 s: série temporal de RSS

- **Objetivo:** atribuir o consumo de memória a uma etapa e a uma variável
- **Método:** `pipeline.live` sobre `live_stream`
- **Entrada:** `{"rate_pps": 2000, "packets": 1200000, "payload": 200, "flows": 100, "protocol": "udp", "pattern": "constant"}`
- **Variáveis:** independentes `{"duration_s": 600}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** operação concluída com todas as medidas de memória presentes
- **Aceitação:** run.completed == true
- **Medidas:** memory.rss_initial_bytes, memory.rss_peak_bytes, memory.rss_final_bytes, memory.python_peak_bytes, memory.growth_bytes_per_unit
- **Timeout:** 900 s; **exige:** libpcap, userns

### MEM-028 — rotatividade de conexões curtas: memória retida com expiração

- **Objetivo:** atribuir o consumo de memória a uma etapa e a uma variável
- **Método:** `analyze.incremental` sobre `tcp_bulk`
- **Entrada:** `{"connections": 20000, "segments": 2, "payload": 1448, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"retention": "expire"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** operação concluída com todas as medidas de memória presentes
- **Aceitação:** run.completed == true
- **Medidas:** memory.rss_initial_bytes, memory.rss_peak_bytes, memory.rss_final_bytes, memory.python_peak_bytes, memory.growth_bytes_per_unit
- **Timeout:** 600 s; **exige:** nada além do Python

### MEM-029 — limite max_stream_bytes sob stream que não termina

- **Objetivo:** atribuir o consumo de memória a uma etapa e a uma variável
- **Método:** `pipeline.replay` sobre `tcp_bulk`
- **Entrada:** `{"connections": 1, "segments": 100000, "payload": 1448, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"max_stream_bytes": 1048576}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** operação concluída com todas as medidas de memória presentes
- **Aceitação:** run.completed == true
- **Medidas:** memory.rss_initial_bytes, memory.rss_peak_bytes, memory.rss_final_bytes
- **Timeout:** 600 s; **exige:** nada além do Python

### MEM-030 — limite max_flows sob excesso de fluxos

- **Objetivo:** atribuir o consumo de memória a uma etapa e a uma variável
- **Método:** `pipeline.replay` sobre `tcp_bulk`
- **Entrada:** `{"connections": 20000, "segments": 1, "payload": 1448, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"max_flows": 1000}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** operação concluída com todas as medidas de memória presentes
- **Aceitação:** run.completed == true; live.evicted_flows > 0
- **Medidas:** memory.rss_initial_bytes, memory.rss_peak_bytes, memory.rss_final_bytes
- **Timeout:** 600 s; **exige:** nada além do Python

### MEM-031 — memória do ajuste standard com 10000 registros

- **Objetivo:** atribuir o consumo de memória a uma etapa e a uma variável
- **Método:** `pre.fit` sobre `pipeline_spec`
- **Entrada:** `{"records": 10000, "fields": 1, "chain": "standard"}`
- **Variáveis:** independentes `{"algorithm": "standard", "records": 10000}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** operação concluída com todas as medidas de memória presentes
- **Aceitação:** run.completed == true; output.records == "fixture.records"
- **Medidas:** memory.rss_initial_bytes, memory.rss_peak_bytes, memory.rss_final_bytes, memory.python_peak_bytes, memory.growth_bytes_per_unit
- **Timeout:** 600 s; **exige:** nada além do Python

### MEM-032 — memória do ajuste standard com 500000 registros

- **Objetivo:** atribuir o consumo de memória a uma etapa e a uma variável
- **Método:** `pre.fit` sobre `pipeline_spec`
- **Entrada:** `{"records": 500000, "fields": 1, "chain": "standard"}`
- **Variáveis:** independentes `{"algorithm": "standard", "records": 500000}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** operação concluída com todas as medidas de memória presentes
- **Aceitação:** run.completed == true; output.records == "fixture.records"
- **Medidas:** memory.rss_initial_bytes, memory.rss_peak_bytes, memory.rss_final_bytes, memory.python_peak_bytes, memory.growth_bytes_per_unit
- **Timeout:** 600 s; **exige:** nada além do Python

### MEM-033 — memória do ajuste minmax com 10000 registros

- **Objetivo:** atribuir o consumo de memória a uma etapa e a uma variável
- **Método:** `pre.fit` sobre `pipeline_spec`
- **Entrada:** `{"records": 10000, "fields": 1, "chain": "minmax"}`
- **Variáveis:** independentes `{"algorithm": "minmax", "records": 10000}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** operação concluída com todas as medidas de memória presentes
- **Aceitação:** run.completed == true; output.records == "fixture.records"
- **Medidas:** memory.rss_initial_bytes, memory.rss_peak_bytes, memory.rss_final_bytes, memory.python_peak_bytes, memory.growth_bytes_per_unit
- **Timeout:** 600 s; **exige:** nada além do Python

### MEM-034 — memória do ajuste minmax com 500000 registros

- **Objetivo:** atribuir o consumo de memória a uma etapa e a uma variável
- **Método:** `pre.fit` sobre `pipeline_spec`
- **Entrada:** `{"records": 500000, "fields": 1, "chain": "minmax"}`
- **Variáveis:** independentes `{"algorithm": "minmax", "records": 500000}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** operação concluída com todas as medidas de memória presentes
- **Aceitação:** run.completed == true; output.records == "fixture.records"
- **Medidas:** memory.rss_initial_bytes, memory.rss_peak_bytes, memory.rss_final_bytes, memory.python_peak_bytes, memory.growth_bytes_per_unit
- **Timeout:** 600 s; **exige:** nada além do Python

### MEM-035 — memória do ajuste robust com 10000 registros

- **Objetivo:** atribuir o consumo de memória a uma etapa e a uma variável
- **Método:** `pre.fit` sobre `pipeline_spec`
- **Entrada:** `{"records": 10000, "fields": 1, "chain": "robust"}`
- **Variáveis:** independentes `{"algorithm": "robust", "records": 10000}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** operação concluída com todas as medidas de memória presentes
- **Aceitação:** run.completed == true; output.records == "fixture.records"
- **Medidas:** memory.rss_initial_bytes, memory.rss_peak_bytes, memory.rss_final_bytes, memory.python_peak_bytes, memory.growth_bytes_per_unit
- **Timeout:** 600 s; **exige:** nada além do Python

### MEM-036 — memória do ajuste robust com 500000 registros

- **Objetivo:** atribuir o consumo de memória a uma etapa e a uma variável
- **Método:** `pre.fit` sobre `pipeline_spec`
- **Entrada:** `{"records": 500000, "fields": 1, "chain": "robust"}`
- **Variáveis:** independentes `{"algorithm": "robust", "records": 500000}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** operação concluída com todas as medidas de memória presentes
- **Aceitação:** run.completed == true; output.records == "fixture.records"
- **Medidas:** memory.rss_initial_bytes, memory.rss_peak_bytes, memory.rss_final_bytes, memory.python_peak_bytes, memory.growth_bytes_per_unit
- **Timeout:** 600 s; **exige:** nada além do Python

### MEM-037 — parâmetros persistidos: pipeline com 1 campo

- **Objetivo:** atribuir o consumo de memória a uma etapa e a uma variável
- **Método:** `pre.serialize` sobre `pipeline_spec`
- **Entrada:** `{"records": 1000, "fields": 1, "chain": "log1p,robust"}`
- **Variáveis:** independentes `{"fields": 1}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** operação concluída com todas as medidas de memória presentes
- **Aceitação:** run.completed == true
- **Medidas:** memory.rss_initial_bytes, memory.rss_peak_bytes, memory.rss_final_bytes, memory.python_peak_bytes
- **Timeout:** 600 s; **exige:** nada além do Python

### MEM-038 — parâmetros persistidos: pipeline com 256 campos

- **Objetivo:** atribuir o consumo de memória a uma etapa e a uma variável
- **Método:** `pre.serialize` sobre `pipeline_spec`
- **Entrada:** `{"records": 1000, "fields": 256, "chain": "log1p,robust"}`
- **Variáveis:** independentes `{"fields": 256}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** operação concluída com todas as medidas de memória presentes
- **Aceitação:** run.completed == true
- **Medidas:** memory.rss_initial_bytes, memory.rss_peak_bytes, memory.rss_final_bytes, memory.python_peak_bytes
- **Timeout:** 600 s; **exige:** nada além do Python

### MEM-039 — memória da transformação sob demanda (gerador)

- **Objetivo:** atribuir o consumo de memória a uma etapa e a uma variável
- **Método:** `pre.transform` sobre `pipeline_spec`
- **Entrada:** `{"records": 500000, "fields": 4, "chain": "log1p,standard"}`
- **Variáveis:** independentes `{"consumption": "lazy"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** operação concluída com todas as medidas de memória presentes
- **Aceitação:** run.completed == true
- **Medidas:** memory.rss_initial_bytes, memory.rss_peak_bytes, memory.rss_final_bytes, memory.python_peak_bytes
- **Timeout:** 600 s; **exige:** nada além do Python

### MEM-040 — memória da renderização JSON

- **Objetivo:** atribuir o consumo de memória a uma etapa e a uma variável
- **Método:** `report.render` sobre `report_input`
- **Entrada:** `{"findings": 20000, "flows": 50000}`
- **Variáveis:** independentes `{"output_format": "json"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** operação concluída com todas as medidas de memória presentes
- **Aceitação:** run.completed == true
- **Medidas:** memory.rss_initial_bytes, memory.rss_peak_bytes, memory.rss_final_bytes, memory.python_peak_bytes
- **Timeout:** 600 s; **exige:** nada além do Python

### MEM-041 — memória da renderização CSV

- **Objetivo:** atribuir o consumo de memória a uma etapa e a uma variável
- **Método:** `report.render` sobre `report_input`
- **Entrada:** `{"findings": 20000, "flows": 50000}`
- **Variáveis:** independentes `{"output_format": "csv"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** operação concluída com todas as medidas de memória presentes
- **Aceitação:** run.completed == true
- **Medidas:** memory.rss_initial_bytes, memory.rss_peak_bytes, memory.rss_final_bytes, memory.python_peak_bytes
- **Timeout:** 600 s; **exige:** nada além do Python

### MEM-042 — 30 execuções no mesmo processo: analyze.capture

- **Objetivo:** atribuir o consumo de memória a uma etapa e a uma variável
- **Método:** `analyze.capture` sobre `tcp_bulk`
- **Entrada:** `{"connections": 100, "segments": 200, "payload": 1448, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"iterations": 30}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** operação concluída com todas as medidas de memória presentes
- **Aceitação:** run.completed == true
- **Medidas:** memory.rss_initial_bytes, memory.rss_peak_bytes, memory.rss_final_bytes, memory.python_peak_bytes, memory.growth_bytes_per_unit
- **Timeout:** 600 s; **exige:** nada além do Python

### MEM-043 — 30 execuções no mesmo processo: pre.fit

- **Objetivo:** atribuir o consumo de memória a uma etapa e a uma variável
- **Método:** `pre.fit` sobre `pipeline_spec`
- **Entrada:** `{"records": 20000, "fields": 4, "chain": "robust"}`
- **Variáveis:** independentes `{"iterations": 30}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** operação concluída com todas as medidas de memória presentes
- **Aceitação:** run.completed == true
- **Medidas:** memory.rss_initial_bytes, memory.rss_peak_bytes, memory.rss_final_bytes, memory.python_peak_bytes, memory.growth_bytes_per_unit
- **Timeout:** 600 s; **exige:** nada além do Python

### MEM-044 — memória após exceção: truncated_capture

- **Objetivo:** atribuir o consumo de memória a uma etapa e a uma variável
- **Método:** `pcap.read` sobre `environment_fault`
- **Entrada:** `{"fault": "truncated_capture"}`
- **Variáveis:** independentes `{"cleanup_after": "truncated_capture"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** operação concluída com todas as medidas de memória presentes
- **Aceitação:** run.completed == true
- **Medidas:** memory.rss_initial_bytes, memory.rss_peak_bytes, memory.rss_final_bytes
- **Timeout:** 600 s; **exige:** nada além do Python

### MEM-045 — memória após exceção: plugin_raises

- **Objetivo:** atribuir o consumo de memória a uma etapa e a uma variável
- **Método:** `plugin.load` sobre `environment_fault`
- **Entrada:** `{"fault": "plugin_raises"}`
- **Variáveis:** independentes `{"cleanup_after": "plugin_raises"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** operação concluída com todas as medidas de memória presentes
- **Aceitação:** run.completed == true
- **Medidas:** memory.rss_initial_bytes, memory.rss_peak_bytes, memory.rss_final_bytes
- **Timeout:** 600 s; **exige:** nada além do Python

### MEM-046 — memória após exceção: source_raises_midway

- **Objetivo:** atribuir o consumo de memória a uma etapa e a uma variável
- **Método:** `pipeline.replay` sobre `environment_fault`
- **Entrada:** `{"fault": "source_raises_midway"}`
- **Variáveis:** independentes `{"cleanup_after": "source_raises_midway"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** operação concluída com todas as medidas de memória presentes
- **Aceitação:** run.completed == true
- **Medidas:** memory.rss_initial_bytes, memory.rss_peak_bytes, memory.rss_final_bytes
- **Timeout:** 600 s; **exige:** nada além do Python

### MEM-047 — memória do conversor de registros JSONL, 1000 linhas

- **Objetivo:** atribuir o consumo de memória a uma etapa e a uma variável
- **Método:** `pre.records` sobre `records`
- **Entrada:** `{"records": 1000, "distribution": "lognormal"}`
- **Variáveis:** independentes `{"lines": 1000}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** operação concluída com todas as medidas de memória presentes
- **Aceitação:** run.completed == true
- **Medidas:** memory.rss_initial_bytes, memory.rss_peak_bytes, memory.rss_final_bytes, memory.python_peak_bytes
- **Timeout:** 600 s; **exige:** nada além do Python

### MEM-048 — memória do conversor de registros JSONL, 100000 linhas

- **Objetivo:** atribuir o consumo de memória a uma etapa e a uma variável
- **Método:** `pre.records` sobre `records`
- **Entrada:** `{"records": 100000, "distribution": "lognormal"}`
- **Variáveis:** independentes `{"lines": 100000}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** operação concluída com todas as medidas de memória presentes
- **Aceitação:** run.completed == true
- **Medidas:** memory.rss_initial_bytes, memory.rss_peak_bytes, memory.rss_final_bytes, memory.python_peak_bytes
- **Timeout:** 600 s; **exige:** nada além do Python

### MEM-049 — memória da análise HTTP com corpos de 1 MB

- **Objetivo:** atribuir o consumo de memória a uma etapa e a uma variável
- **Método:** `analyze.capture` sobre `http_exchanges`
- **Entrada:** `{"connections": 100, "requests": 1, "body": 1000000, "framing": "content-length", "status": 200}`
- **Variáveis:** independentes `{"body": 1000000}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** operação concluída com todas as medidas de memória presentes
- **Aceitação:** run.completed == true
- **Medidas:** memory.rss_initial_bytes, memory.rss_peak_bytes, memory.rss_final_bytes, memory.python_peak_bytes
- **Timeout:** 600 s; **exige:** nada além do Python

### MEM-050 — memória da montagem do dicionário de relatório

- **Objetivo:** atribuir o consumo de memória a uma etapa e a uma variável
- **Método:** `report.build` sobre `report_input`
- **Entrada:** `{"findings": 20000, "flows": 50000}`
- **Variáveis:** independentes `{"stage": "build"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** operação concluída com todas as medidas de memória presentes
- **Aceitação:** run.completed == true
- **Medidas:** memory.rss_initial_bytes, memory.rss_peak_bytes, memory.rss_final_bytes, memory.python_peak_bytes
- **Timeout:** 600 s; **exige:** nada além do Python

## DBG — Diagnóstico

### DBG-001 — regra tcp.no_syn_ack: SYN repetido sem resposta × controle: handshake completo

- **Objetivo:** medir detecção e falso positivo da regra com gabarito por construção
- **Hipótese:** a regra dispara na condição e não dispara no controle
- **Método:** `analyze.capture` sobre `rule_scenario`
- **Entrada:** `{"rule": "tcp.no_syn_ack", "positive": "SYN repetido sem resposta", "negative": "handshake completo"}`
- **Variáveis:** independentes `{"rule": "tcp.no_syn_ack"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** tcp.no_syn_ack presente no positivo e ausente no controle
- **Aceitação:** run.completed == true; diagnostic.detected_positive == true; diagnostic.fired_negative == false; diagnostic.evidence_complete == true
- **Medidas:** time.wall_seconds, diagnostic.latency_seconds
- **Timeout:** 60 s; **exige:** nada além do Python

### DBG-002 — regra tcp.handshake_unfinished: SYN e SYN-ACK sem ACK final × controle: handshake completo

- **Objetivo:** medir detecção e falso positivo da regra com gabarito por construção
- **Hipótese:** a regra dispara na condição e não dispara no controle
- **Método:** `analyze.capture` sobre `rule_scenario`
- **Entrada:** `{"rule": "tcp.handshake_unfinished", "positive": "SYN e SYN-ACK sem ACK final", "negative": "handshake completo"}`
- **Variáveis:** independentes `{"rule": "tcp.handshake_unfinished"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** tcp.handshake_unfinished presente no positivo e ausente no controle
- **Aceitação:** run.completed == true; diagnostic.detected_positive == true; diagnostic.fired_negative == false; diagnostic.evidence_complete == true
- **Medidas:** time.wall_seconds, diagnostic.latency_seconds
- **Timeout:** 60 s; **exige:** nada além do Python

### DBG-003 — regra tcp.connection_refused: SYN respondido com RST × controle: RST após handshake completo

- **Objetivo:** medir detecção e falso positivo da regra com gabarito por construção
- **Hipótese:** a regra dispara na condição e não dispara no controle
- **Método:** `analyze.capture` sobre `rule_scenario`
- **Entrada:** `{"rule": "tcp.connection_refused", "positive": "SYN respondido com RST", "negative": "RST após handshake completo"}`
- **Variáveis:** independentes `{"rule": "tcp.connection_refused"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** tcp.connection_refused presente no positivo e ausente no controle
- **Aceitação:** run.completed == true; diagnostic.detected_positive == true; diagnostic.fired_negative == false; diagnostic.evidence_complete == true
- **Medidas:** time.wall_seconds, diagnostic.latency_seconds
- **Timeout:** 60 s; **exige:** nada além do Python

### DBG-004 — regra tcp.reset: conexão encerrada por RST × controle: encerramento por FIN

- **Objetivo:** medir detecção e falso positivo da regra com gabarito por construção
- **Hipótese:** a regra dispara na condição e não dispara no controle
- **Método:** `analyze.capture` sobre `rule_scenario`
- **Entrada:** `{"rule": "tcp.reset", "positive": "conexão encerrada por RST", "negative": "encerramento por FIN"}`
- **Variáveis:** independentes `{"rule": "tcp.reset"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** tcp.reset presente no positivo e ausente no controle
- **Aceitação:** run.completed == true; diagnostic.detected_positive == true; diagnostic.fired_negative == false; diagnostic.evidence_complete == true
- **Medidas:** time.wall_seconds, diagnostic.latency_seconds
- **Timeout:** 60 s; **exige:** nada além do Python

### DBG-005 — regra tcp.overlap_conflict: mesma sequência com bytes diferentes × controle: reenvio com bytes idênticos

- **Objetivo:** medir detecção e falso positivo da regra com gabarito por construção
- **Hipótese:** a regra dispara na condição e não dispara no controle
- **Método:** `analyze.capture` sobre `rule_scenario`
- **Entrada:** `{"rule": "tcp.overlap_conflict", "positive": "mesma sequência com bytes diferentes", "negative": "reenvio com bytes idênticos"}`
- **Variáveis:** independentes `{"rule": "tcp.overlap_conflict"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** tcp.overlap_conflict presente no positivo e ausente no controle
- **Aceitação:** run.completed == true; diagnostic.detected_positive == true; diagnostic.fired_negative == false; diagnostic.evidence_complete == true
- **Medidas:** time.wall_seconds, diagnostic.latency_seconds
- **Timeout:** 60 s; **exige:** nada além do Python

### DBG-006 — regra tcp.missing_segments: lacuna nunca confirmada × controle: lacuna confirmada pelo receptor

- **Objetivo:** medir detecção e falso positivo da regra com gabarito por construção
- **Hipótese:** a regra dispara na condição e não dispara no controle
- **Método:** `analyze.capture` sobre `rule_scenario`
- **Entrada:** `{"rule": "tcp.missing_segments", "positive": "lacuna nunca confirmada", "negative": "lacuna confirmada pelo receptor"}`
- **Variáveis:** independentes `{"rule": "tcp.missing_segments"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** tcp.missing_segments presente no positivo e ausente no controle
- **Aceitação:** run.completed == true; diagnostic.detected_positive == true; diagnostic.fired_negative == false; diagnostic.evidence_complete == true
- **Medidas:** time.wall_seconds, diagnostic.latency_seconds
- **Timeout:** 60 s; **exige:** nada além do Python

### DBG-007 — regra tcp.retransmission: 1 reenvio (limiar mínimo 1) × controle: nenhum reenvio

- **Objetivo:** medir detecção e falso positivo da regra com gabarito por construção
- **Hipótese:** a regra dispara na condição e não dispara no controle
- **Método:** `analyze.capture` sobre `rule_scenario`
- **Entrada:** `{"rule": "tcp.retransmission", "positive": "1 reenvio (limiar mínimo 1)", "negative": "nenhum reenvio"}`
- **Variáveis:** independentes `{"rule": "tcp.retransmission"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** tcp.retransmission presente no positivo e ausente no controle
- **Aceitação:** run.completed == true; diagnostic.detected_positive == true; diagnostic.fired_negative == false; diagnostic.evidence_complete == true
- **Medidas:** time.wall_seconds, diagnostic.latency_seconds
- **Timeout:** 60 s; **exige:** nada além do Python

### DBG-008 — regra tcp.duplicate_acks: 3 ACKs duplicados (limiar 3) × controle: 2 ACKs duplicados

- **Objetivo:** medir detecção e falso positivo da regra com gabarito por construção
- **Hipótese:** a regra dispara na condição e não dispara no controle
- **Método:** `analyze.capture` sobre `rule_scenario`
- **Entrada:** `{"rule": "tcp.duplicate_acks", "positive": "3 ACKs duplicados (limiar 3)", "negative": "2 ACKs duplicados"}`
- **Variáveis:** independentes `{"rule": "tcp.duplicate_acks"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** tcp.duplicate_acks presente no positivo e ausente no controle
- **Aceitação:** run.completed == true; diagnostic.detected_positive == true; diagnostic.fired_negative == false; diagnostic.evidence_complete == true
- **Medidas:** time.wall_seconds, diagnostic.latency_seconds
- **Timeout:** 60 s; **exige:** nada além do Python

### DBG-009 — regra tcp.zero_window: janela anunciada 0 × controle: janela 65000

- **Objetivo:** medir detecção e falso positivo da regra com gabarito por construção
- **Hipótese:** a regra dispara na condição e não dispara no controle
- **Método:** `analyze.capture` sobre `rule_scenario`
- **Entrada:** `{"rule": "tcp.zero_window", "positive": "janela anunciada 0", "negative": "janela 65000"}`
- **Variáveis:** independentes `{"rule": "tcp.zero_window"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** tcp.zero_window presente no positivo e ausente no controle
- **Aceitação:** run.completed == true; diagnostic.detected_positive == true; diagnostic.fired_negative == false; diagnostic.evidence_complete == true
- **Medidas:** time.wall_seconds, diagnostic.latency_seconds
- **Timeout:** 60 s; **exige:** nada além do Python

### DBG-010 — regra tcp.slow_handshake: RTT de 1,001 s (limiar 1,0 s) × controle: RTT de 0,999 s

- **Objetivo:** medir detecção e falso positivo da regra com gabarito por construção
- **Hipótese:** a regra dispara na condição e não dispara no controle
- **Método:** `analyze.capture` sobre `rule_scenario`
- **Entrada:** `{"rule": "tcp.slow_handshake", "positive": "RTT de 1,001 s (limiar 1,0 s)", "negative": "RTT de 0,999 s"}`
- **Variáveis:** independentes `{"rule": "tcp.slow_handshake"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** tcp.slow_handshake presente no positivo e ausente no controle
- **Aceitação:** run.completed == true; diagnostic.detected_positive == true; diagnostic.fired_negative == false; diagnostic.evidence_complete == true
- **Medidas:** time.wall_seconds, diagnostic.latency_seconds
- **Timeout:** 60 s; **exige:** nada além do Python

### DBG-011 — regra http.slow: resposta após 2,001 s (limiar 2,0 s) × controle: resposta após 1,999 s

- **Objetivo:** medir detecção e falso positivo da regra com gabarito por construção
- **Hipótese:** a regra dispara na condição e não dispara no controle
- **Método:** `analyze.capture` sobre `rule_scenario`
- **Entrada:** `{"rule": "http.slow", "positive": "resposta após 2,001 s (limiar 2,0 s)", "negative": "resposta após 1,999 s"}`
- **Variáveis:** independentes `{"rule": "http.slow"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** http.slow presente no positivo e ausente no controle
- **Aceitação:** run.completed == true; diagnostic.detected_positive == true; diagnostic.fired_negative == false; diagnostic.evidence_complete == true
- **Medidas:** time.wall_seconds, diagnostic.latency_seconds
- **Timeout:** 60 s; **exige:** nada além do Python

### DBG-012 — regra dns.no_response: consulta sem resposta e 10 s de captura depois × controle: consulta respondida

- **Objetivo:** medir detecção e falso positivo da regra com gabarito por construção
- **Hipótese:** a regra dispara na condição e não dispara no controle
- **Método:** `analyze.capture` sobre `rule_scenario`
- **Entrada:** `{"rule": "dns.no_response", "positive": "consulta sem resposta e 10 s de captura depois", "negative": "consulta respondida"}`
- **Variáveis:** independentes `{"rule": "dns.no_response"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** dns.no_response presente no positivo e ausente no controle
- **Aceitação:** run.completed == true; diagnostic.detected_positive == true; diagnostic.fired_negative == false; diagnostic.evidence_complete == true
- **Medidas:** time.wall_seconds, diagnostic.latency_seconds
- **Timeout:** 60 s; **exige:** nada além do Python

### DBG-013 — regra dns.slow: resposta após 1,001 s (limiar 1,0 s) × controle: resposta após 0,999 s

- **Objetivo:** medir detecção e falso positivo da regra com gabarito por construção
- **Hipótese:** a regra dispara na condição e não dispara no controle
- **Método:** `analyze.capture` sobre `rule_scenario`
- **Entrada:** `{"rule": "dns.slow", "positive": "resposta após 1,001 s (limiar 1,0 s)", "negative": "resposta após 0,999 s"}`
- **Variáveis:** independentes `{"rule": "dns.slow"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** dns.slow presente no positivo e ausente no controle
- **Aceitação:** run.completed == true; diagnostic.detected_positive == true; diagnostic.fired_negative == false; diagnostic.evidence_complete == true
- **Medidas:** time.wall_seconds, diagnostic.latency_seconds
- **Timeout:** 60 s; **exige:** nada além do Python

### DBG-014 — regra dns.nxdomain: rcode 3 × controle: rcode 0

- **Objetivo:** medir detecção e falso positivo da regra com gabarito por construção
- **Hipótese:** a regra dispara na condição e não dispara no controle
- **Método:** `analyze.capture` sobre `rule_scenario`
- **Entrada:** `{"rule": "dns.nxdomain", "positive": "rcode 3", "negative": "rcode 0"}`
- **Variáveis:** independentes `{"rule": "dns.nxdomain"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** dns.nxdomain presente no positivo e ausente no controle
- **Aceitação:** run.completed == true; diagnostic.detected_positive == true; diagnostic.fired_negative == false; diagnostic.evidence_complete == true
- **Medidas:** time.wall_seconds, diagnostic.latency_seconds
- **Timeout:** 60 s; **exige:** nada além do Python

### DBG-015 — regra dns.servfail: rcode 2 × controle: rcode 3

- **Objetivo:** medir detecção e falso positivo da regra com gabarito por construção
- **Hipótese:** a regra dispara na condição e não dispara no controle
- **Método:** `analyze.capture` sobre `rule_scenario`
- **Entrada:** `{"rule": "dns.servfail", "positive": "rcode 2", "negative": "rcode 3"}`
- **Variáveis:** independentes `{"rule": "dns.servfail"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** dns.servfail presente no positivo e ausente no controle
- **Aceitação:** run.completed == true; diagnostic.detected_positive == true; diagnostic.fired_negative == false; diagnostic.evidence_complete == true
- **Medidas:** time.wall_seconds, diagnostic.latency_seconds
- **Timeout:** 60 s; **exige:** nada além do Python

### DBG-016 — regra dns.refused: rcode 5 × controle: rcode 2

- **Objetivo:** medir detecção e falso positivo da regra com gabarito por construção
- **Hipótese:** a regra dispara na condição e não dispara no controle
- **Método:** `analyze.capture` sobre `rule_scenario`
- **Entrada:** `{"rule": "dns.refused", "positive": "rcode 5", "negative": "rcode 2"}`
- **Variáveis:** independentes `{"rule": "dns.refused"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** dns.refused presente no positivo e ausente no controle
- **Aceitação:** run.completed == true; diagnostic.detected_positive == true; diagnostic.fired_negative == false; diagnostic.evidence_complete == true
- **Medidas:** time.wall_seconds, diagnostic.latency_seconds
- **Timeout:** 60 s; **exige:** nada além do Python

### DBG-017 — regra dns.id_mismatch: resposta com identificador diferente × controle: identificador igual

- **Objetivo:** medir detecção e falso positivo da regra com gabarito por construção
- **Hipótese:** a regra dispara na condição e não dispara no controle
- **Método:** `analyze.capture` sobre `rule_scenario`
- **Entrada:** `{"rule": "dns.id_mismatch", "positive": "resposta com identificador diferente", "negative": "identificador igual"}`
- **Variáveis:** independentes `{"rule": "dns.id_mismatch"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** dns.id_mismatch presente no positivo e ausente no controle
- **Aceitação:** run.completed == true; diagnostic.detected_positive == true; diagnostic.fired_negative == false; diagnostic.evidence_complete == true
- **Medidas:** time.wall_seconds, diagnostic.latency_seconds
- **Timeout:** 60 s; **exige:** nada além do Python

### DBG-018 — regra dns.repeated: 3 consultas iguais (limiar 3) × controle: 2 consultas iguais

- **Objetivo:** medir detecção e falso positivo da regra com gabarito por construção
- **Hipótese:** a regra dispara na condição e não dispara no controle
- **Método:** `analyze.capture` sobre `rule_scenario`
- **Entrada:** `{"rule": "dns.repeated", "positive": "3 consultas iguais (limiar 3)", "negative": "2 consultas iguais"}`
- **Variáveis:** independentes `{"rule": "dns.repeated"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** dns.repeated presente no positivo e ausente no controle
- **Aceitação:** run.completed == true; diagnostic.detected_positive == true; diagnostic.fired_negative == false; diagnostic.evidence_complete == true
- **Medidas:** time.wall_seconds, diagnostic.latency_seconds
- **Timeout:** 60 s; **exige:** nada além do Python

### DBG-019 — regra dns.malformed: mensagem cortada em 3 bytes × controle: mensagem íntegra

- **Objetivo:** medir detecção e falso positivo da regra com gabarito por construção
- **Hipótese:** a regra dispara na condição e não dispara no controle
- **Método:** `analyze.capture` sobre `rule_scenario`
- **Entrada:** `{"rule": "dns.malformed", "positive": "mensagem cortada em 3 bytes", "negative": "mensagem íntegra"}`
- **Variáveis:** independentes `{"rule": "dns.malformed"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** dns.malformed presente no positivo e ausente no controle
- **Aceitação:** run.completed == true; diagnostic.detected_positive == true; diagnostic.fired_negative == false; diagnostic.evidence_complete == true
- **Medidas:** time.wall_seconds, diagnostic.latency_seconds
- **Timeout:** 60 s; **exige:** nada além do Python

### DBG-020 — regra tls.incomplete_handshake: ClientHello sem resposta × controle: handshake completo

- **Objetivo:** medir detecção e falso positivo da regra com gabarito por construção
- **Hipótese:** a regra dispara na condição e não dispara no controle
- **Método:** `analyze.capture` sobre `rule_scenario`
- **Entrada:** `{"rule": "tls.incomplete_handshake", "positive": "ClientHello sem resposta", "negative": "handshake completo"}`
- **Variáveis:** independentes `{"rule": "tls.incomplete_handshake"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** tls.incomplete_handshake presente no positivo e ausente no controle
- **Aceitação:** run.completed == true; diagnostic.detected_positive == true; diagnostic.fired_negative == false; diagnostic.evidence_complete == true
- **Medidas:** time.wall_seconds, diagnostic.latency_seconds
- **Timeout:** 60 s; **exige:** nada além do Python

### DBG-021 — regra tls.probable_rejection: registro cifrado de 19 bytes e encerramento × controle: registro cifrado de 53 bytes e encerramento

- **Objetivo:** medir detecção e falso positivo da regra com gabarito por construção
- **Hipótese:** a regra dispara na condição e não dispara no controle
- **Método:** `analyze.capture` sobre `rule_scenario`
- **Entrada:** `{"rule": "tls.probable_rejection", "positive": "registro cifrado de 19 bytes e encerramento", "negative": "registro cifrado de 53 bytes e encerramento"}`
- **Variáveis:** independentes `{"rule": "tls.probable_rejection"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** tls.probable_rejection presente no positivo e ausente no controle
- **Aceitação:** run.completed == true; diagnostic.detected_positive == true; diagnostic.fired_negative == false; diagnostic.evidence_complete == true
- **Medidas:** time.wall_seconds, diagnostic.latency_seconds
- **Timeout:** 60 s; **exige:** nada além do Python

### DBG-022 — regra tls.certificate_rejected: alerta de certificado (código 48) × controle: alerta sem relação (código 70)

- **Objetivo:** medir detecção e falso positivo da regra com gabarito por construção
- **Hipótese:** a regra dispara na condição e não dispara no controle
- **Método:** `analyze.capture` sobre `rule_scenario`
- **Entrada:** `{"rule": "tls.certificate_rejected", "positive": "alerta de certificado (código 48)", "negative": "alerta sem relação (código 70)"}`
- **Variáveis:** independentes `{"rule": "tls.certificate_rejected"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** tls.certificate_rejected presente no positivo e ausente no controle
- **Aceitação:** run.completed == true; diagnostic.detected_positive == true; diagnostic.fired_negative == false; diagnostic.evidence_complete == true
- **Medidas:** time.wall_seconds, diagnostic.latency_seconds
- **Timeout:** 60 s; **exige:** nada além do Python

### DBG-023 — regra tls.obsolete_version: servidor seleciona TLS 1.0 × controle: servidor seleciona TLS 1.2

- **Objetivo:** medir detecção e falso positivo da regra com gabarito por construção
- **Hipótese:** a regra dispara na condição e não dispara no controle
- **Método:** `analyze.capture` sobre `rule_scenario`
- **Entrada:** `{"rule": "tls.obsolete_version", "positive": "servidor seleciona TLS 1.0", "negative": "servidor seleciona TLS 1.2"}`
- **Variáveis:** independentes `{"rule": "tls.obsolete_version"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** tls.obsolete_version presente no positivo e ausente no controle
- **Aceitação:** run.completed == true; diagnostic.detected_positive == true; diagnostic.fired_negative == false; diagnostic.evidence_complete == true
- **Medidas:** time.wall_seconds, diagnostic.latency_seconds
- **Timeout:** 60 s; **exige:** nada além do Python

### DBG-024 — regra tls.unoffered_selection: suíte ausente do ClientHello × controle: suíte oferecida

- **Objetivo:** medir detecção e falso positivo da regra com gabarito por construção
- **Hipótese:** a regra dispara na condição e não dispara no controle
- **Método:** `analyze.capture` sobre `rule_scenario`
- **Entrada:** `{"rule": "tls.unoffered_selection", "positive": "suíte ausente do ClientHello", "negative": "suíte oferecida"}`
- **Variáveis:** independentes `{"rule": "tls.unoffered_selection"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** tls.unoffered_selection presente no positivo e ausente no controle
- **Aceitação:** run.completed == true; diagnostic.detected_positive == true; diagnostic.fired_negative == false; diagnostic.evidence_complete == true
- **Medidas:** time.wall_seconds, diagnostic.latency_seconds
- **Timeout:** 60 s; **exige:** nada além do Python

### DBG-025 — regra http.client_error: status 404 × controle: status 200

- **Objetivo:** medir detecção e falso positivo da regra com gabarito por construção
- **Hipótese:** a regra dispara na condição e não dispara no controle
- **Método:** `analyze.capture` sobre `rule_scenario`
- **Entrada:** `{"rule": "http.client_error", "positive": "status 404", "negative": "status 200"}`
- **Variáveis:** independentes `{"rule": "http.client_error"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** http.client_error presente no positivo e ausente no controle
- **Aceitação:** run.completed == true; diagnostic.detected_positive == true; diagnostic.fired_negative == false; diagnostic.evidence_complete == true
- **Medidas:** time.wall_seconds, diagnostic.latency_seconds
- **Timeout:** 60 s; **exige:** nada além do Python

### DBG-026 — regra http.server_error: status 500 × controle: status 404

- **Objetivo:** medir detecção e falso positivo da regra com gabarito por construção
- **Hipótese:** a regra dispara na condição e não dispara no controle
- **Método:** `analyze.capture` sobre `rule_scenario`
- **Entrada:** `{"rule": "http.server_error", "positive": "status 500", "negative": "status 404"}`
- **Variáveis:** independentes `{"rule": "http.server_error"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** http.server_error presente no positivo e ausente no controle
- **Aceitação:** run.completed == true; diagnostic.detected_positive == true; diagnostic.fired_negative == false; diagnostic.evidence_complete == true
- **Medidas:** time.wall_seconds, diagnostic.latency_seconds
- **Timeout:** 60 s; **exige:** nada além do Python

### DBG-027 — regra http.no_response: requisição sem resposta e conexão encerrada × controle: requisição respondida

- **Objetivo:** medir detecção e falso positivo da regra com gabarito por construção
- **Hipótese:** a regra dispara na condição e não dispara no controle
- **Método:** `analyze.capture` sobre `rule_scenario`
- **Entrada:** `{"rule": "http.no_response", "positive": "requisição sem resposta e conexão encerrada", "negative": "requisição respondida"}`
- **Variáveis:** independentes `{"rule": "http.no_response"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** http.no_response presente no positivo e ausente no controle
- **Aceitação:** run.completed == true; diagnostic.detected_positive == true; diagnostic.fired_negative == false; diagnostic.evidence_complete == true
- **Medidas:** time.wall_seconds, diagnostic.latency_seconds
- **Timeout:** 60 s; **exige:** nada além do Python

### DBG-028 — regra http.incomplete: corpo 1 byte menor que Content-Length × controle: corpo completo

- **Objetivo:** medir detecção e falso positivo da regra com gabarito por construção
- **Hipótese:** a regra dispara na condição e não dispara no controle
- **Método:** `analyze.capture` sobre `rule_scenario`
- **Entrada:** `{"rule": "http.incomplete", "positive": "corpo 1 byte menor que Content-Length", "negative": "corpo completo"}`
- **Variáveis:** independentes `{"rule": "http.incomplete"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** http.incomplete presente no positivo e ausente no controle
- **Aceitação:** run.completed == true; diagnostic.detected_positive == true; diagnostic.fired_negative == false; diagnostic.evidence_complete == true
- **Medidas:** time.wall_seconds, diagnostic.latency_seconds
- **Timeout:** 60 s; **exige:** nada além do Python

### DBG-029 — regra icmp.unreachable: ICMP tipo 3 código 3 × controle: ICMP tipo 11 código 0

- **Objetivo:** medir detecção e falso positivo da regra com gabarito por construção
- **Hipótese:** a regra dispara na condição e não dispara no controle
- **Método:** `analyze.capture` sobre `rule_scenario`
- **Entrada:** `{"rule": "icmp.unreachable", "positive": "ICMP tipo 3 código 3", "negative": "ICMP tipo 11 código 0"}`
- **Variáveis:** independentes `{"rule": "icmp.unreachable"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** icmp.unreachable presente no positivo e ausente no controle
- **Aceitação:** run.completed == true; diagnostic.detected_positive == true; diagnostic.fired_negative == false; diagnostic.evidence_complete == true
- **Medidas:** time.wall_seconds, diagnostic.latency_seconds
- **Timeout:** 60 s; **exige:** nada além do Python

### DBG-030 — regra icmp.packet_too_big: ICMP tipo 3 código 4 × controle: ICMP tipo 3 código 3

- **Objetivo:** medir detecção e falso positivo da regra com gabarito por construção
- **Hipótese:** a regra dispara na condição e não dispara no controle
- **Método:** `analyze.capture` sobre `rule_scenario`
- **Entrada:** `{"rule": "icmp.packet_too_big", "positive": "ICMP tipo 3 código 4", "negative": "ICMP tipo 3 código 3"}`
- **Variáveis:** independentes `{"rule": "icmp.packet_too_big"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** icmp.packet_too_big presente no positivo e ausente no controle
- **Aceitação:** run.completed == true; diagnostic.detected_positive == true; diagnostic.fired_negative == false; diagnostic.evidence_complete == true
- **Medidas:** time.wall_seconds, diagnostic.latency_seconds
- **Timeout:** 60 s; **exige:** nada além do Python

### DBG-031 — regra arp.address_conflict: um IP anunciado por dois MACs × controle: um IP sempre no mesmo MAC

- **Objetivo:** medir detecção e falso positivo da regra com gabarito por construção
- **Hipótese:** a regra dispara na condição e não dispara no controle
- **Método:** `analyze.capture` sobre `rule_scenario`
- **Entrada:** `{"rule": "arp.address_conflict", "positive": "um IP anunciado por dois MACs", "negative": "um IP sempre no mesmo MAC"}`
- **Variáveis:** independentes `{"rule": "arp.address_conflict"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** arp.address_conflict presente no positivo e ausente no controle
- **Aceitação:** run.completed == true; diagnostic.detected_positive == true; diagnostic.fired_negative == false; diagnostic.evidence_complete == true
- **Medidas:** time.wall_seconds, diagnostic.latency_seconds
- **Timeout:** 60 s; **exige:** nada além do Python

### DBG-032 — regra arp.no_reply: 3 pedidos sem resposta (limiar 3) × controle: 2 pedidos sem resposta

- **Objetivo:** medir detecção e falso positivo da regra com gabarito por construção
- **Hipótese:** a regra dispara na condição e não dispara no controle
- **Método:** `analyze.capture` sobre `rule_scenario`
- **Entrada:** `{"rule": "arp.no_reply", "positive": "3 pedidos sem resposta (limiar 3)", "negative": "2 pedidos sem resposta"}`
- **Variáveis:** independentes `{"rule": "arp.no_reply"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** arp.no_reply presente no positivo e ausente no controle
- **Aceitação:** run.completed == true; diagnostic.detected_positive == true; diagnostic.fired_negative == false; diagnostic.evidence_complete == true
- **Medidas:** time.wall_seconds, diagnostic.latency_seconds
- **Timeout:** 60 s; **exige:** nada além do Python

### DBG-033 — regra tcp.capture_loss: ACK cobre bytes ausentes da captura × controle: ACK não cobre os bytes ausentes

- **Objetivo:** medir detecção e falso positivo da regra com gabarito por construção
- **Hipótese:** a regra dispara na condição e não dispara no controle
- **Método:** `analyze.capture` sobre `rule_scenario`
- **Entrada:** `{"rule": "tcp.capture_loss", "positive": "ACK cobre bytes ausentes da captura", "negative": "ACK não cobre os bytes ausentes"}`
- **Variáveis:** independentes `{"rule": "tcp.capture_loss"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** tcp.capture_loss presente no positivo e ausente no controle
- **Aceitação:** run.completed == true; diagnostic.detected_positive == true; diagnostic.fired_negative == false; diagnostic.evidence_complete == true
- **Medidas:** time.wall_seconds, diagnostic.latency_seconds
- **Timeout:** 60 s; **exige:** nada além do Python

### DBG-034 — regra tcp.one_way: dados em um só sentido × controle: dados e ACKs nos dois sentidos

- **Objetivo:** medir detecção e falso positivo da regra com gabarito por construção
- **Hipótese:** a regra dispara na condição e não dispara no controle
- **Método:** `analyze.capture` sobre `rule_scenario`
- **Entrada:** `{"rule": "tcp.one_way", "positive": "dados em um só sentido", "negative": "dados e ACKs nos dois sentidos"}`
- **Variáveis:** independentes `{"rule": "tcp.one_way"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** tcp.one_way presente no positivo e ausente no controle
- **Aceitação:** run.completed == true; diagnostic.detected_positive == true; diagnostic.fired_negative == false; diagnostic.evidence_complete == true
- **Medidas:** time.wall_seconds, diagnostic.latency_seconds
- **Timeout:** 60 s; **exige:** nada além do Python

### DBG-035 — regra app.port_mismatch: bytes não HTTP na porta 80 × controle: HTTP na porta 80

- **Objetivo:** medir detecção e falso positivo da regra com gabarito por construção
- **Hipótese:** a regra dispara na condição e não dispara no controle
- **Método:** `analyze.capture` sobre `rule_scenario`
- **Entrada:** `{"rule": "app.port_mismatch", "positive": "bytes não HTTP na porta 80", "negative": "HTTP na porta 80"}`
- **Variáveis:** independentes `{"rule": "app.port_mismatch"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** app.port_mismatch presente no positivo e ausente no controle
- **Aceitação:** run.completed == true; diagnostic.detected_positive == true; diagnostic.fired_negative == false; diagnostic.evidence_complete == true
- **Medidas:** time.wall_seconds, diagnostic.latency_seconds
- **Timeout:** 60 s; **exige:** nada além do Python

### DBG-036 — defeito injetado: capture_truncated_record

- **Objetivo:** verificar se a saída localiza um defeito conhecido
- **Método:** `pcap.read` sobre `fault_input`
- **Entrada:** `{"fault": "capture_truncated_record"}`
- **Variáveis:** independentes `{"fault": "capture_truncated_record"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** aviso, sem exceção cuja mensagem contém o localizador do defeito
- **Aceitação:** run.completed == true; error.message contains "fixture.locator"
- **Medidas:** time.wall_seconds, diagnostic.latency_seconds
- **Timeout:** 60 s; **exige:** nada além do Python

### DBG-037 — defeito injetado: capture_bad_magic

- **Objetivo:** verificar se a saída localiza um defeito conhecido
- **Método:** `pcap.read` sobre `fault_input`
- **Entrada:** `{"fault": "capture_bad_magic"}`
- **Variáveis:** independentes `{"fault": "capture_bad_magic"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** exceção PcapReadError cuja mensagem contém o localizador do defeito
- **Aceitação:** error.class == "PcapReadError"; error.message contains "fixture.locator"
- **Medidas:** time.wall_seconds, diagnostic.latency_seconds
- **Timeout:** 60 s; **exige:** nada além do Python

### DBG-038 — defeito injetado: config_unknown_key

- **Objetivo:** verificar se a saída localiza um defeito conhecido
- **Método:** `config.parse` sobre `fault_input`
- **Entrada:** `{"fault": "config_unknown_key"}`
- **Variáveis:** independentes `{"fault": "config_unknown_key"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** exceção ConfigError cuja mensagem contém o localizador do defeito
- **Aceitação:** error.class == "ConfigError"; error.message contains "fixture.locator"
- **Medidas:** time.wall_seconds, diagnostic.latency_seconds
- **Timeout:** 60 s; **exige:** nada além do Python

### DBG-039 — defeito injetado: config_threshold_wrong_type

- **Objetivo:** verificar se a saída localiza um defeito conhecido
- **Método:** `config.parse` sobre `fault_input`
- **Entrada:** `{"fault": "config_threshold_wrong_type"}`
- **Variáveis:** independentes `{"fault": "config_threshold_wrong_type"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** exceção ConfigError cuja mensagem contém o localizador do defeito
- **Aceitação:** error.class == "ConfigError"; error.message contains "fixture.locator"
- **Medidas:** time.wall_seconds, diagnostic.latency_seconds
- **Timeout:** 60 s; **exige:** nada além do Python

### DBG-040 — defeito injetado: config_unknown_rule

- **Objetivo:** verificar se a saída localiza um defeito conhecido
- **Método:** `config.parse` sobre `fault_input`
- **Entrada:** `{"fault": "config_unknown_rule"}`
- **Variáveis:** independentes `{"fault": "config_unknown_rule"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** exceção ConfigError cuja mensagem contém o localizador do defeito
- **Aceitação:** error.class == "ConfigError"; error.message contains "fixture.locator"
- **Medidas:** time.wall_seconds, diagnostic.latency_seconds
- **Timeout:** 60 s; **exige:** nada além do Python

### DBG-041 — defeito injetado: spec_unknown_field

- **Objetivo:** verificar se a saída localiza um defeito conhecido
- **Método:** `pre.fit` sobre `fault_input`
- **Entrada:** `{"fault": "spec_unknown_field"}`
- **Variáveis:** independentes `{"fault": "spec_unknown_field"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** exceção PreprocessingError cuja mensagem contém o localizador do defeito
- **Aceitação:** error.class == "PreprocessingError"; error.message contains "fixture.locator"
- **Medidas:** time.wall_seconds, diagnostic.latency_seconds
- **Timeout:** 60 s; **exige:** nada além do Python

### DBG-042 — defeito injetado: spec_identifier_field

- **Objetivo:** verificar se a saída localiza um defeito conhecido
- **Método:** `pre.fit` sobre `fault_input`
- **Entrada:** `{"fault": "spec_identifier_field"}`
- **Variáveis:** independentes `{"fault": "spec_identifier_field"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** exceção PreprocessingError cuja mensagem contém o localizador do defeito
- **Aceitação:** error.class == "PreprocessingError"; error.message contains "fixture.locator"
- **Medidas:** time.wall_seconds, diagnostic.latency_seconds
- **Timeout:** 60 s; **exige:** nada além do Python

### DBG-043 — defeito injetado: params_incoherent_scale

- **Objetivo:** verificar se a saída localiza um defeito conhecido
- **Método:** `pre.serialize` sobre `fault_input`
- **Entrada:** `{"fault": "params_incoherent_scale"}`
- **Variáveis:** independentes `{"fault": "params_incoherent_scale"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** exceção PreprocessingError cuja mensagem contém o localizador do defeito
- **Aceitação:** error.class == "PreprocessingError"; error.message contains "fixture.locator"
- **Medidas:** time.wall_seconds, diagnostic.latency_seconds
- **Timeout:** 60 s; **exige:** nada além do Python

### DBG-044 — defeito injetado: params_fingerprint_mismatch

- **Objetivo:** verificar se a saída localiza um defeito conhecido
- **Método:** `pre.serialize` sobre `fault_input`
- **Entrada:** `{"fault": "params_fingerprint_mismatch"}`
- **Variáveis:** independentes `{"fault": "params_fingerprint_mismatch"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** exceção PreprocessingError cuja mensagem contém o localizador do defeito
- **Aceitação:** error.class == "PreprocessingError"; error.message contains "fixture.locator"
- **Medidas:** time.wall_seconds, diagnostic.latency_seconds
- **Timeout:** 60 s; **exige:** nada além do Python

### DBG-045 — defeito injetado: params_missing_key

- **Objetivo:** verificar se a saída localiza um defeito conhecido
- **Método:** `pre.serialize` sobre `fault_input`
- **Entrada:** `{"fault": "params_missing_key"}`
- **Variáveis:** independentes `{"fault": "params_missing_key"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** exceção PreprocessingError cuja mensagem contém o localizador do defeito
- **Aceitação:** error.class == "PreprocessingError"; error.message contains "fixture.locator"
- **Medidas:** time.wall_seconds, diagnostic.latency_seconds
- **Timeout:** 60 s; **exige:** nada além do Python

### DBG-046 — defeito injetado: plugin_without_register

- **Objetivo:** verificar se a saída localiza um defeito conhecido
- **Método:** `plugin.load` sobre `fault_input`
- **Entrada:** `{"fault": "plugin_without_register"}`
- **Variáveis:** independentes `{"fault": "plugin_without_register"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** exceção PluginError cuja mensagem contém o localizador do defeito
- **Aceitação:** error.class == "PluginError"; error.message contains "fixture.locator"
- **Medidas:** time.wall_seconds, diagnostic.latency_seconds
- **Timeout:** 60 s; **exige:** nada além do Python

### DBG-047 — defeito injetado: plugin_raises

- **Objetivo:** verificar se a saída localiza um defeito conhecido
- **Método:** `plugin.load` sobre `fault_input`
- **Entrada:** `{"fault": "plugin_raises"}`
- **Variáveis:** independentes `{"fault": "plugin_raises"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** exceção PluginError cuja mensagem contém o localizador do defeito
- **Aceitação:** error.class == "PluginError"; error.message contains "fixture.locator"
- **Medidas:** time.wall_seconds, diagnostic.latency_seconds
- **Timeout:** 60 s; **exige:** nada além do Python

### DBG-048 — defeito injetado: plugin_world_writable

- **Objetivo:** verificar se a saída localiza um defeito conhecido
- **Método:** `plugin.load` sobre `fault_input`
- **Entrada:** `{"fault": "plugin_world_writable"}`
- **Variáveis:** independentes `{"fault": "plugin_world_writable"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** exceção PluginError cuja mensagem contém o localizador do defeito
- **Aceitação:** error.class == "PluginError"; error.message contains "fixture.locator"
- **Medidas:** time.wall_seconds, diagnostic.latency_seconds
- **Timeout:** 60 s; **exige:** nada além do Python

### DBG-049 — defeito injetado: jsonl_invalid_line

- **Objetivo:** verificar se a saída localiza um defeito conhecido
- **Método:** `pre.records` sobre `fault_input`
- **Entrada:** `{"fault": "jsonl_invalid_line"}`
- **Variáveis:** independentes `{"fault": "jsonl_invalid_line"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** exceção PreprocessingError cuja mensagem contém o localizador do defeito
- **Aceitação:** error.class == "PreprocessingError"; error.message contains "fixture.locator"
- **Medidas:** time.wall_seconds, diagnostic.latency_seconds
- **Timeout:** 60 s; **exige:** nada além do Python

### DBG-050 — defeito injetado: dissector_raises

- **Objetivo:** verificar se a saída localiza um defeito conhecido
- **Método:** `dissect.packets` sobre `fault_input`
- **Entrada:** `{"fault": "dissector_raises"}`
- **Variáveis:** independentes `{"fault": "dissector_raises"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** aviso, sem exceção cuja mensagem contém o localizador do defeito
- **Aceitação:** run.completed == true; error.message contains "fixture.locator"
- **Medidas:** time.wall_seconds, diagnostic.latency_seconds
- **Timeout:** 60 s; **exige:** nada além do Python

## LIV — Tráfego ao vivo

### LIV-001 — taxa oferecida: 500 pps

- **Objetivo:** observar captura, perda e processamento sob tráfego controlado
- **Hipótese:** capturados = analisados + descartados na fila
- **Método:** `pipeline.live` sobre `live_stream`
- **Entrada:** `{"rate_pps": 500, "packets": 50000, "payload": 200, "flows": 10, "protocol": "udp", "pattern": "constant"}`
- **Variáveis:** independentes `{"rate_pps": 500}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** contabilidade fechada; perdas são registradas por estágio, sem serem ocultadas
- **Aceitação:** run.completed == true; live.unaccounted == 0
- **Medidas:** live.sent, live.captured, live.analyzed, live.dropped_queue, live.dropped_kernel, live.queue_high_water, memory.rss_peak_bytes, time.cpu_seconds, latency.samples
- **Timeout:** 180 s; **exige:** libpcap, userns

### LIV-002 — taxa oferecida: 2000 pps

- **Objetivo:** observar captura, perda e processamento sob tráfego controlado
- **Hipótese:** capturados = analisados + descartados na fila
- **Método:** `pipeline.live` sobre `live_stream`
- **Entrada:** `{"rate_pps": 2000, "packets": 50000, "payload": 200, "flows": 10, "protocol": "udp", "pattern": "constant"}`
- **Variáveis:** independentes `{"rate_pps": 2000}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** contabilidade fechada; perdas são registradas por estágio, sem serem ocultadas
- **Aceitação:** run.completed == true; live.unaccounted == 0
- **Medidas:** live.sent, live.captured, live.analyzed, live.dropped_queue, live.dropped_kernel, live.queue_high_water, memory.rss_peak_bytes, time.cpu_seconds, latency.samples
- **Timeout:** 180 s; **exige:** libpcap, userns

### LIV-003 — taxa oferecida: 5000 pps

- **Objetivo:** observar captura, perda e processamento sob tráfego controlado
- **Hipótese:** capturados = analisados + descartados na fila
- **Método:** `pipeline.live` sobre `live_stream`
- **Entrada:** `{"rate_pps": 5000, "packets": 50000, "payload": 200, "flows": 10, "protocol": "udp", "pattern": "constant"}`
- **Variáveis:** independentes `{"rate_pps": 5000}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** contabilidade fechada; perdas são registradas por estágio, sem serem ocultadas
- **Aceitação:** run.completed == true; live.unaccounted == 0
- **Medidas:** live.sent, live.captured, live.analyzed, live.dropped_queue, live.dropped_kernel, live.queue_high_water, memory.rss_peak_bytes, time.cpu_seconds, latency.samples
- **Timeout:** 180 s; **exige:** libpcap, userns

### LIV-004 — taxa oferecida: 10000 pps

- **Objetivo:** observar captura, perda e processamento sob tráfego controlado
- **Hipótese:** capturados = analisados + descartados na fila
- **Método:** `pipeline.live` sobre `live_stream`
- **Entrada:** `{"rate_pps": 10000, "packets": 50000, "payload": 200, "flows": 10, "protocol": "udp", "pattern": "constant"}`
- **Variáveis:** independentes `{"rate_pps": 10000}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** contabilidade fechada; perdas são registradas por estágio, sem serem ocultadas
- **Aceitação:** run.completed == true; live.unaccounted == 0
- **Medidas:** live.sent, live.captured, live.analyzed, live.dropped_queue, live.dropped_kernel, live.queue_high_water, memory.rss_peak_bytes, time.cpu_seconds, latency.samples
- **Timeout:** 180 s; **exige:** libpcap, userns

### LIV-005 — taxa oferecida: 20000 pps

- **Objetivo:** observar captura, perda e processamento sob tráfego controlado
- **Hipótese:** capturados = analisados + descartados na fila
- **Método:** `pipeline.live` sobre `live_stream`
- **Entrada:** `{"rate_pps": 20000, "packets": 50000, "payload": 200, "flows": 10, "protocol": "udp", "pattern": "constant"}`
- **Variáveis:** independentes `{"rate_pps": 20000}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** contabilidade fechada; perdas são registradas por estágio, sem serem ocultadas
- **Aceitação:** run.completed == true; live.unaccounted == 0
- **Medidas:** live.sent, live.captured, live.analyzed, live.dropped_queue, live.dropped_kernel, live.queue_high_water, memory.rss_peak_bytes, time.cpu_seconds, latency.samples
- **Timeout:** 180 s; **exige:** libpcap, userns

### LIV-006 — taxa oferecida: 50000 pps

- **Objetivo:** observar captura, perda e processamento sob tráfego controlado
- **Hipótese:** capturados = analisados + descartados na fila
- **Método:** `pipeline.live` sobre `live_stream`
- **Entrada:** `{"rate_pps": 50000, "packets": 50000, "payload": 200, "flows": 10, "protocol": "udp", "pattern": "constant"}`
- **Variáveis:** independentes `{"rate_pps": 50000}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** contabilidade fechada; perdas são registradas por estágio, sem serem ocultadas
- **Aceitação:** run.completed == true; live.unaccounted == 0
- **Medidas:** live.sent, live.captured, live.analyzed, live.dropped_queue, live.dropped_kernel, live.queue_high_water, memory.rss_peak_bytes, time.cpu_seconds, latency.samples
- **Timeout:** 180 s; **exige:** libpcap, userns

### LIV-007 — taxa oferecida: taxa máxima do gerador

- **Objetivo:** observar captura, perda e processamento sob tráfego controlado
- **Hipótese:** capturados = analisados + descartados na fila
- **Método:** `pipeline.live` sobre `live_stream`
- **Entrada:** `{"rate_pps": 0, "packets": 50000, "payload": 200, "flows": 10, "protocol": "udp", "pattern": "constant"}`
- **Variáveis:** independentes `{"rate_pps": 0}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** contabilidade fechada; perdas são registradas por estágio, sem serem ocultadas
- **Aceitação:** run.completed == true; live.unaccounted == 0
- **Medidas:** live.sent, live.captured, live.analyzed, live.dropped_queue, live.dropped_kernel, live.queue_high_water, memory.rss_peak_bytes, time.cpu_seconds, latency.samples
- **Timeout:** 180 s; **exige:** libpcap, userns

### LIV-008 — payload de 18 B

- **Objetivo:** observar captura, perda e processamento sob tráfego controlado
- **Hipótese:** capturados = analisados + descartados na fila
- **Método:** `pipeline.live` sobre `live_stream`
- **Entrada:** `{"rate_pps": 5000, "packets": 50000, "payload": 18, "flows": 10, "protocol": "udp", "pattern": "constant"}`
- **Variáveis:** independentes `{"payload": 18}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** contabilidade fechada; perdas são registradas por estágio, sem serem ocultadas
- **Aceitação:** run.completed == true; live.unaccounted == 0
- **Medidas:** live.sent, live.captured, live.analyzed, live.dropped_queue, live.dropped_kernel, live.queue_high_water, memory.rss_peak_bytes, time.cpu_seconds, latency.samples
- **Timeout:** 180 s; **exige:** libpcap, userns

### LIV-009 — payload de 64 B

- **Objetivo:** observar captura, perda e processamento sob tráfego controlado
- **Hipótese:** capturados = analisados + descartados na fila
- **Método:** `pipeline.live` sobre `live_stream`
- **Entrada:** `{"rate_pps": 5000, "packets": 50000, "payload": 64, "flows": 10, "protocol": "udp", "pattern": "constant"}`
- **Variáveis:** independentes `{"payload": 64}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** contabilidade fechada; perdas são registradas por estágio, sem serem ocultadas
- **Aceitação:** run.completed == true; live.unaccounted == 0
- **Medidas:** live.sent, live.captured, live.analyzed, live.dropped_queue, live.dropped_kernel, live.queue_high_water, memory.rss_peak_bytes, time.cpu_seconds, latency.samples
- **Timeout:** 180 s; **exige:** libpcap, userns

### LIV-010 — payload de 512 B

- **Objetivo:** observar captura, perda e processamento sob tráfego controlado
- **Hipótese:** capturados = analisados + descartados na fila
- **Método:** `pipeline.live` sobre `live_stream`
- **Entrada:** `{"rate_pps": 5000, "packets": 50000, "payload": 512, "flows": 10, "protocol": "udp", "pattern": "constant"}`
- **Variáveis:** independentes `{"payload": 512}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** contabilidade fechada; perdas são registradas por estágio, sem serem ocultadas
- **Aceitação:** run.completed == true; live.unaccounted == 0
- **Medidas:** live.sent, live.captured, live.analyzed, live.dropped_queue, live.dropped_kernel, live.queue_high_water, memory.rss_peak_bytes, time.cpu_seconds, latency.samples
- **Timeout:** 180 s; **exige:** libpcap, userns

### LIV-011 — payload de 1024 B

- **Objetivo:** observar captura, perda e processamento sob tráfego controlado
- **Hipótese:** capturados = analisados + descartados na fila
- **Método:** `pipeline.live` sobre `live_stream`
- **Entrada:** `{"rate_pps": 5000, "packets": 50000, "payload": 1024, "flows": 10, "protocol": "udp", "pattern": "constant"}`
- **Variáveis:** independentes `{"payload": 1024}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** contabilidade fechada; perdas são registradas por estágio, sem serem ocultadas
- **Aceitação:** run.completed == true; live.unaccounted == 0
- **Medidas:** live.sent, live.captured, live.analyzed, live.dropped_queue, live.dropped_kernel, live.queue_high_water, memory.rss_peak_bytes, time.cpu_seconds, latency.samples
- **Timeout:** 180 s; **exige:** libpcap, userns

### LIV-012 — payload de 1400 B

- **Objetivo:** observar captura, perda e processamento sob tráfego controlado
- **Hipótese:** capturados = analisados + descartados na fila
- **Método:** `pipeline.live` sobre `live_stream`
- **Entrada:** `{"rate_pps": 5000, "packets": 50000, "payload": 1400, "flows": 10, "protocol": "udp", "pattern": "constant"}`
- **Variáveis:** independentes `{"payload": 1400}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** contabilidade fechada; perdas são registradas por estágio, sem serem ocultadas
- **Aceitação:** run.completed == true; live.unaccounted == 0
- **Medidas:** live.sent, live.captured, live.analyzed, live.dropped_queue, live.dropped_kernel, live.queue_high_water, memory.rss_peak_bytes, time.cpu_seconds, latency.samples
- **Timeout:** 180 s; **exige:** libpcap, userns

### LIV-013 — protocolo: udp

- **Objetivo:** observar captura, perda e processamento sob tráfego controlado
- **Hipótese:** capturados = analisados + descartados na fila
- **Método:** `pipeline.live` sobre `live_stream`
- **Entrada:** `{"rate_pps": 5000, "packets": 50000, "payload": 200, "flows": 10, "protocol": "udp", "pattern": "constant"}`
- **Variáveis:** independentes `{"protocol": "udp"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** contabilidade fechada; perdas são registradas por estágio, sem serem ocultadas
- **Aceitação:** run.completed == true; live.unaccounted == 0
- **Medidas:** live.sent, live.captured, live.analyzed, live.dropped_queue, live.dropped_kernel, live.queue_high_water, memory.rss_peak_bytes, time.cpu_seconds, latency.samples
- **Timeout:** 180 s; **exige:** libpcap, userns

### LIV-014 — protocolo: dns

- **Objetivo:** observar captura, perda e processamento sob tráfego controlado
- **Hipótese:** capturados = analisados + descartados na fila
- **Método:** `pipeline.live` sobre `live_stream`
- **Entrada:** `{"rate_pps": 5000, "packets": 50000, "payload": 200, "flows": 10, "protocol": "dns", "pattern": "constant"}`
- **Variáveis:** independentes `{"protocol": "dns"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** contabilidade fechada; perdas são registradas por estágio, sem serem ocultadas
- **Aceitação:** run.completed == true; live.unaccounted == 0
- **Medidas:** live.sent, live.captured, live.analyzed, live.dropped_queue, live.dropped_kernel, live.queue_high_water, memory.rss_peak_bytes, time.cpu_seconds, latency.samples
- **Timeout:** 180 s; **exige:** libpcap, userns

### LIV-015 — protocolo: tcp

- **Objetivo:** observar captura, perda e processamento sob tráfego controlado
- **Hipótese:** capturados = analisados + descartados na fila
- **Método:** `pipeline.live` sobre `live_stream`
- **Entrada:** `{"rate_pps": 5000, "packets": 50000, "payload": 200, "flows": 10, "protocol": "tcp", "pattern": "constant"}`
- **Variáveis:** independentes `{"protocol": "tcp"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** contabilidade fechada; perdas são registradas por estágio, sem serem ocultadas
- **Aceitação:** run.completed == true; live.unaccounted == 0
- **Medidas:** live.sent, live.captured, live.analyzed, live.dropped_queue, live.dropped_kernel, live.queue_high_water, memory.rss_peak_bytes, time.cpu_seconds, latency.samples
- **Timeout:** 180 s; **exige:** libpcap, userns

### LIV-016 — protocolo: http

- **Objetivo:** observar captura, perda e processamento sob tráfego controlado
- **Hipótese:** capturados = analisados + descartados na fila
- **Método:** `pipeline.live` sobre `live_stream`
- **Entrada:** `{"rate_pps": 5000, "packets": 50000, "payload": 200, "flows": 10, "protocol": "http", "pattern": "constant"}`
- **Variáveis:** independentes `{"protocol": "http"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** contabilidade fechada; perdas são registradas por estágio, sem serem ocultadas
- **Aceitação:** run.completed == true; live.unaccounted == 0
- **Medidas:** live.sent, live.captured, live.analyzed, live.dropped_queue, live.dropped_kernel, live.queue_high_water, memory.rss_peak_bytes, time.cpu_seconds, latency.samples
- **Timeout:** 180 s; **exige:** libpcap, userns

### LIV-017 — protocolo: tls

- **Objetivo:** observar captura, perda e processamento sob tráfego controlado
- **Hipótese:** capturados = analisados + descartados na fila
- **Método:** `pipeline.live` sobre `live_stream`
- **Entrada:** `{"rate_pps": 5000, "packets": 50000, "payload": 200, "flows": 10, "protocol": "tls", "pattern": "constant"}`
- **Variáveis:** independentes `{"protocol": "tls"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** contabilidade fechada; perdas são registradas por estágio, sem serem ocultadas
- **Aceitação:** run.completed == true; live.unaccounted == 0
- **Medidas:** live.sent, live.captured, live.analyzed, live.dropped_queue, live.dropped_kernel, live.queue_high_water, memory.rss_peak_bytes, time.cpu_seconds, latency.samples
- **Timeout:** 180 s; **exige:** libpcap, userns

### LIV-018 — protocolo: mixed

- **Objetivo:** observar captura, perda e processamento sob tráfego controlado
- **Hipótese:** capturados = analisados + descartados na fila
- **Método:** `pipeline.live` sobre `live_stream`
- **Entrada:** `{"rate_pps": 5000, "packets": 50000, "payload": 200, "flows": 10, "protocol": "mixed", "pattern": "constant"}`
- **Variáveis:** independentes `{"protocol": "mixed"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** contabilidade fechada; perdas são registradas por estágio, sem serem ocultadas
- **Aceitação:** run.completed == true; live.unaccounted == 0
- **Medidas:** live.sent, live.captured, live.analyzed, live.dropped_queue, live.dropped_kernel, live.queue_high_water, memory.rss_peak_bytes, time.cpu_seconds, latency.samples
- **Timeout:** 180 s; **exige:** libpcap, userns

### LIV-019 — 1 fluxos simultâneos

- **Objetivo:** observar captura, perda e processamento sob tráfego controlado
- **Hipótese:** capturados = analisados + descartados na fila
- **Método:** `pipeline.live` sobre `live_stream`
- **Entrada:** `{"rate_pps": 5000, "packets": 50000, "payload": 200, "flows": 1, "protocol": "udp", "pattern": "constant"}`
- **Variáveis:** independentes `{"flows": 1}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** contabilidade fechada; perdas são registradas por estágio, sem serem ocultadas
- **Aceitação:** run.completed == true; live.unaccounted == 0
- **Medidas:** live.sent, live.captured, live.analyzed, live.dropped_queue, live.dropped_kernel, live.queue_high_water, memory.rss_peak_bytes, time.cpu_seconds, latency.samples
- **Timeout:** 180 s; **exige:** libpcap, userns

### LIV-020 — 100 fluxos simultâneos

- **Objetivo:** observar captura, perda e processamento sob tráfego controlado
- **Hipótese:** capturados = analisados + descartados na fila
- **Método:** `pipeline.live` sobre `live_stream`
- **Entrada:** `{"rate_pps": 5000, "packets": 50000, "payload": 200, "flows": 100, "protocol": "udp", "pattern": "constant"}`
- **Variáveis:** independentes `{"flows": 100}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** contabilidade fechada; perdas são registradas por estágio, sem serem ocultadas
- **Aceitação:** run.completed == true; live.unaccounted == 0
- **Medidas:** live.sent, live.captured, live.analyzed, live.dropped_queue, live.dropped_kernel, live.queue_high_water, memory.rss_peak_bytes, time.cpu_seconds, latency.samples
- **Timeout:** 180 s; **exige:** libpcap, userns

### LIV-021 — 1000 fluxos simultâneos

- **Objetivo:** observar captura, perda e processamento sob tráfego controlado
- **Hipótese:** capturados = analisados + descartados na fila
- **Método:** `pipeline.live` sobre `live_stream`
- **Entrada:** `{"rate_pps": 5000, "packets": 50000, "payload": 200, "flows": 1000, "protocol": "udp", "pattern": "constant"}`
- **Variáveis:** independentes `{"flows": 1000}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** contabilidade fechada; perdas são registradas por estágio, sem serem ocultadas
- **Aceitação:** run.completed == true; live.unaccounted == 0
- **Medidas:** live.sent, live.captured, live.analyzed, live.dropped_queue, live.dropped_kernel, live.queue_high_water, memory.rss_peak_bytes, time.cpu_seconds, latency.samples
- **Timeout:** 180 s; **exige:** libpcap, userns

### LIV-022 — 10000 fluxos simultâneos

- **Objetivo:** observar captura, perda e processamento sob tráfego controlado
- **Hipótese:** capturados = analisados + descartados na fila
- **Método:** `pipeline.live` sobre `live_stream`
- **Entrada:** `{"rate_pps": 5000, "packets": 50000, "payload": 200, "flows": 10000, "protocol": "udp", "pattern": "constant"}`
- **Variáveis:** independentes `{"flows": 10000}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** contabilidade fechada; perdas são registradas por estágio, sem serem ocultadas
- **Aceitação:** run.completed == true; live.unaccounted == 0
- **Medidas:** live.sent, live.captured, live.analyzed, live.dropped_queue, live.dropped_kernel, live.queue_high_water, memory.rss_peak_bytes, time.cpu_seconds, latency.samples
- **Timeout:** 180 s; **exige:** libpcap, userns

### LIV-023 — conexões TCP com duração de 0.01 s

- **Objetivo:** observar captura, perda e processamento sob tráfego controlado
- **Hipótese:** capturados = analisados + descartados na fila
- **Método:** `pipeline.live` sobre `live_stream`
- **Entrada:** `{"rate_pps": 5000, "packets": 50000, "payload": 200, "flows": 10, "protocol": "tcp", "pattern": "lifetime:0.01"}`
- **Variáveis:** independentes `{"connection_seconds": 0.01}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** contabilidade fechada; perdas são registradas por estágio, sem serem ocultadas
- **Aceitação:** run.completed == true; live.unaccounted == 0
- **Medidas:** live.sent, live.captured, live.analyzed, live.dropped_queue, live.dropped_kernel, live.queue_high_water, memory.rss_peak_bytes, time.cpu_seconds, latency.samples
- **Timeout:** 180 s; **exige:** libpcap, userns

### LIV-024 — conexões TCP com duração de 1 s

- **Objetivo:** observar captura, perda e processamento sob tráfego controlado
- **Hipótese:** capturados = analisados + descartados na fila
- **Método:** `pipeline.live` sobre `live_stream`
- **Entrada:** `{"rate_pps": 5000, "packets": 50000, "payload": 200, "flows": 10, "protocol": "tcp", "pattern": "lifetime:1"}`
- **Variáveis:** independentes `{"connection_seconds": 1}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** contabilidade fechada; perdas são registradas por estágio, sem serem ocultadas
- **Aceitação:** run.completed == true; live.unaccounted == 0
- **Medidas:** live.sent, live.captured, live.analyzed, live.dropped_queue, live.dropped_kernel, live.queue_high_water, memory.rss_peak_bytes, time.cpu_seconds, latency.samples
- **Timeout:** 180 s; **exige:** libpcap, userns

### LIV-025 — conexões TCP com duração de 30 s

- **Objetivo:** observar captura, perda e processamento sob tráfego controlado
- **Hipótese:** capturados = analisados + descartados na fila
- **Método:** `pipeline.live` sobre `live_stream`
- **Entrada:** `{"rate_pps": 5000, "packets": 50000, "payload": 200, "flows": 10, "protocol": "tcp", "pattern": "lifetime:30"}`
- **Variáveis:** independentes `{"connection_seconds": 30}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** contabilidade fechada; perdas são registradas por estágio, sem serem ocultadas
- **Aceitação:** run.completed == true; live.unaccounted == 0
- **Medidas:** live.sent, live.captured, live.analyzed, live.dropped_queue, live.dropped_kernel, live.queue_high_water, memory.rss_peak_bytes, time.cpu_seconds, latency.samples
- **Timeout:** 180 s; **exige:** libpcap, userns

### LIV-026 — rajadas de 100 pacotes

- **Objetivo:** observar captura, perda e processamento sob tráfego controlado
- **Hipótese:** capturados = analisados + descartados na fila
- **Método:** `pipeline.live` sobre `live_stream`
- **Entrada:** `{"rate_pps": 5000, "packets": 50000, "payload": 200, "flows": 10, "protocol": "udp", "pattern": "burst:100"}`
- **Variáveis:** independentes `{"burst": 100}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** contabilidade fechada; perdas são registradas por estágio, sem serem ocultadas
- **Aceitação:** run.completed == true; live.unaccounted == 0
- **Medidas:** live.sent, live.captured, live.analyzed, live.dropped_queue, live.dropped_kernel, live.queue_high_water, memory.rss_peak_bytes, time.cpu_seconds, latency.samples
- **Timeout:** 180 s; **exige:** libpcap, userns

### LIV-027 — rajadas de 1000 pacotes

- **Objetivo:** observar captura, perda e processamento sob tráfego controlado
- **Hipótese:** capturados = analisados + descartados na fila
- **Método:** `pipeline.live` sobre `live_stream`
- **Entrada:** `{"rate_pps": 5000, "packets": 50000, "payload": 200, "flows": 10, "protocol": "udp", "pattern": "burst:1000"}`
- **Variáveis:** independentes `{"burst": 1000}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** contabilidade fechada; perdas são registradas por estágio, sem serem ocultadas
- **Aceitação:** run.completed == true; live.unaccounted == 0
- **Medidas:** live.sent, live.captured, live.analyzed, live.dropped_queue, live.dropped_kernel, live.queue_high_water, memory.rss_peak_bytes, time.cpu_seconds, latency.samples
- **Timeout:** 180 s; **exige:** libpcap, userns

### LIV-028 — rajadas de 10000 pacotes

- **Objetivo:** observar captura, perda e processamento sob tráfego controlado
- **Hipótese:** capturados = analisados + descartados na fila
- **Método:** `pipeline.live` sobre `live_stream`
- **Entrada:** `{"rate_pps": 5000, "packets": 50000, "payload": 200, "flows": 10, "protocol": "udp", "pattern": "burst:10000"}`
- **Variáveis:** independentes `{"burst": 10000}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** contabilidade fechada; perdas são registradas por estágio, sem serem ocultadas
- **Aceitação:** run.completed == true; live.unaccounted == 0
- **Medidas:** live.sent, live.captured, live.analyzed, live.dropped_queue, live.dropped_kernel, live.queue_high_water, memory.rss_peak_bytes, time.cpu_seconds, latency.samples
- **Timeout:** 180 s; **exige:** libpcap, userns

### LIV-029 — rajadas de 50000 pacotes

- **Objetivo:** observar captura, perda e processamento sob tráfego controlado
- **Hipótese:** capturados = analisados + descartados na fila
- **Método:** `pipeline.live` sobre `live_stream`
- **Entrada:** `{"rate_pps": 5000, "packets": 50000, "payload": 200, "flows": 10, "protocol": "udp", "pattern": "burst:50000"}`
- **Variáveis:** independentes `{"burst": 50000}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** contabilidade fechada; perdas são registradas por estágio, sem serem ocultadas
- **Aceitação:** run.completed == true; live.unaccounted == 0
- **Medidas:** live.sent, live.captured, live.analyzed, live.dropped_queue, live.dropped_kernel, live.queue_high_water, memory.rss_peak_bytes, time.cpu_seconds, latency.samples
- **Timeout:** 180 s; **exige:** libpcap, userns

### LIV-030 — fila de capacidade 1 a 20000 pps

- **Objetivo:** observar captura, perda e processamento sob tráfego controlado
- **Hipótese:** capturados = analisados + descartados na fila
- **Método:** `pipeline.live` sobre `live_stream`
- **Entrada:** `{"rate_pps": 20000, "packets": 50000, "payload": 200, "flows": 10, "protocol": "udp", "pattern": "constant"}`
- **Variáveis:** independentes `{"queue_packets": 1}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** contabilidade fechada; perdas são registradas por estágio, sem serem ocultadas
- **Aceitação:** run.completed == true; live.unaccounted == 0; live.queue_high_water <= 1
- **Medidas:** live.sent, live.captured, live.analyzed, live.dropped_queue, live.dropped_kernel, live.queue_high_water, memory.rss_peak_bytes, time.cpu_seconds, latency.samples
- **Timeout:** 180 s; **exige:** libpcap, userns

### LIV-031 — fila de capacidade 100 a 20000 pps

- **Objetivo:** observar captura, perda e processamento sob tráfego controlado
- **Hipótese:** capturados = analisados + descartados na fila
- **Método:** `pipeline.live` sobre `live_stream`
- **Entrada:** `{"rate_pps": 20000, "packets": 50000, "payload": 200, "flows": 10, "protocol": "udp", "pattern": "constant"}`
- **Variáveis:** independentes `{"queue_packets": 100}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** contabilidade fechada; perdas são registradas por estágio, sem serem ocultadas
- **Aceitação:** run.completed == true; live.unaccounted == 0; live.queue_high_water <= 100
- **Medidas:** live.sent, live.captured, live.analyzed, live.dropped_queue, live.dropped_kernel, live.queue_high_water, memory.rss_peak_bytes, time.cpu_seconds, latency.samples
- **Timeout:** 180 s; **exige:** libpcap, userns

### LIV-032 — fila de capacidade 1000 a 20000 pps

- **Objetivo:** observar captura, perda e processamento sob tráfego controlado
- **Hipótese:** capturados = analisados + descartados na fila
- **Método:** `pipeline.live` sobre `live_stream`
- **Entrada:** `{"rate_pps": 20000, "packets": 50000, "payload": 200, "flows": 10, "protocol": "udp", "pattern": "constant"}`
- **Variáveis:** independentes `{"queue_packets": 1000}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** contabilidade fechada; perdas são registradas por estágio, sem serem ocultadas
- **Aceitação:** run.completed == true; live.unaccounted == 0; live.queue_high_water <= 1000
- **Medidas:** live.sent, live.captured, live.analyzed, live.dropped_queue, live.dropped_kernel, live.queue_high_water, memory.rss_peak_bytes, time.cpu_seconds, latency.samples
- **Timeout:** 180 s; **exige:** libpcap, userns

### LIV-033 — fila de capacidade 20000 a 20000 pps

- **Objetivo:** observar captura, perda e processamento sob tráfego controlado
- **Hipótese:** capturados = analisados + descartados na fila
- **Método:** `pipeline.live` sobre `live_stream`
- **Entrada:** `{"rate_pps": 20000, "packets": 50000, "payload": 200, "flows": 10, "protocol": "udp", "pattern": "constant"}`
- **Variáveis:** independentes `{"queue_packets": 20000}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** contabilidade fechada; perdas são registradas por estágio, sem serem ocultadas
- **Aceitação:** run.completed == true; live.unaccounted == 0; live.queue_high_water <= 20000
- **Medidas:** live.sent, live.captured, live.analyzed, live.dropped_queue, live.dropped_kernel, live.queue_high_water, memory.rss_peak_bytes, time.cpu_seconds, latency.samples
- **Timeout:** 180 s; **exige:** libpcap, userns

### LIV-034 — consumidor com atraso injetado de 50 µs por pacote

- **Objetivo:** observar captura, perda e processamento sob tráfego controlado
- **Hipótese:** capturados = analisados + descartados na fila
- **Método:** `pipeline.live` sobre `live_stream`
- **Entrada:** `{"rate_pps": 5000, "packets": 50000, "payload": 200, "flows": 10, "protocol": "udp", "pattern": "constant"}`
- **Variáveis:** independentes `{"consumer_delay_us": 50}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** contabilidade fechada; perdas são registradas por estágio, sem serem ocultadas
- **Aceitação:** run.completed == true; live.unaccounted == 0
- **Medidas:** live.sent, live.captured, live.analyzed, live.dropped_queue, live.dropped_kernel, live.queue_high_water, memory.rss_peak_bytes, time.cpu_seconds, latency.samples
- **Timeout:** 180 s; **exige:** libpcap, userns

### LIV-035 — consumidor com atraso injetado de 500 µs por pacote

- **Objetivo:** observar captura, perda e processamento sob tráfego controlado
- **Hipótese:** capturados = analisados + descartados na fila
- **Método:** `pipeline.live` sobre `live_stream`
- **Entrada:** `{"rate_pps": 5000, "packets": 50000, "payload": 200, "flows": 10, "protocol": "udp", "pattern": "constant"}`
- **Variáveis:** independentes `{"consumer_delay_us": 500}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** contabilidade fechada; perdas são registradas por estágio, sem serem ocultadas
- **Aceitação:** run.completed == true; live.unaccounted == 0
- **Medidas:** live.sent, live.captured, live.analyzed, live.dropped_queue, live.dropped_kernel, live.queue_high_water, memory.rss_peak_bytes, time.cpu_seconds, latency.samples
- **Timeout:** 180 s; **exige:** libpcap, userns

### LIV-036 — consumidor com atraso injetado de 5000 µs por pacote

- **Objetivo:** observar captura, perda e processamento sob tráfego controlado
- **Hipótese:** capturados = analisados + descartados na fila
- **Método:** `pipeline.live` sobre `live_stream`
- **Entrada:** `{"rate_pps": 5000, "packets": 50000, "payload": 200, "flows": 10, "protocol": "udp", "pattern": "constant"}`
- **Variáveis:** independentes `{"consumer_delay_us": 5000}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** contabilidade fechada; perdas são registradas por estágio, sem serem ocultadas
- **Aceitação:** run.completed == true; live.unaccounted == 0
- **Medidas:** live.sent, live.captured, live.analyzed, live.dropped_queue, live.dropped_kernel, live.queue_high_water, memory.rss_peak_bytes, time.cpu_seconds, latency.samples
- **Timeout:** 180 s; **exige:** libpcap, userns

### LIV-037 — tráfego com 5 s de ociosidade no meio

- **Objetivo:** observar captura, perda e processamento sob tráfego controlado
- **Hipótese:** capturados = analisados + descartados na fila
- **Método:** `pipeline.live` sobre `live_stream`
- **Entrada:** `{"rate_pps": 2000, "packets": 10000, "payload": 200, "flows": 10, "protocol": "udp", "pattern": "idle:5"}`
- **Variáveis:** independentes `{"idle_seconds": 5}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** contabilidade fechada; perdas são registradas por estágio, sem serem ocultadas
- **Aceitação:** run.completed == true; live.unaccounted == 0
- **Medidas:** live.sent, live.captured, live.analyzed, live.dropped_queue, live.dropped_kernel, live.queue_high_water, memory.rss_peak_bytes, time.cpu_seconds, latency.samples
- **Timeout:** 180 s; **exige:** libpcap, userns

### LIV-038 — tráfego com 30 s de ociosidade no meio

- **Objetivo:** observar captura, perda e processamento sob tráfego controlado
- **Hipótese:** capturados = analisados + descartados na fila
- **Método:** `pipeline.live` sobre `live_stream`
- **Entrada:** `{"rate_pps": 2000, "packets": 10000, "payload": 200, "flows": 10, "protocol": "udp", "pattern": "idle:30"}`
- **Variáveis:** independentes `{"idle_seconds": 30}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** contabilidade fechada; perdas são registradas por estágio, sem serem ocultadas
- **Aceitação:** run.completed == true; live.unaccounted == 0
- **Medidas:** live.sent, live.captured, live.analyzed, live.dropped_queue, live.dropped_kernel, live.queue_high_water, memory.rss_peak_bytes, time.cpu_seconds, latency.samples
- **Timeout:** 180 s; **exige:** libpcap, userns

### LIV-039 — saturação com backpressure=block

- **Objetivo:** observar captura, perda e processamento sob tráfego controlado
- **Hipótese:** capturados = analisados + descartados na fila
- **Método:** `pipeline.live` sobre `live_stream`
- **Entrada:** `{"rate_pps": 0, "packets": 100000, "payload": 200, "flows": 10, "protocol": "udp", "pattern": "constant"}`
- **Variáveis:** independentes `{"backpressure": "block", "queue_packets": 1000}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** contabilidade fechada; perdas são registradas por estágio, sem serem ocultadas
- **Aceitação:** run.completed == true; live.unaccounted == 0; live.dropped_queue == 0
- **Medidas:** live.sent, live.captured, live.analyzed, live.dropped_queue, live.dropped_kernel, live.queue_high_water, memory.rss_peak_bytes, time.cpu_seconds, latency.samples
- **Timeout:** 180 s; **exige:** libpcap, userns

### LIV-040 — saturação com backpressure=drop

- **Objetivo:** observar captura, perda e processamento sob tráfego controlado
- **Hipótese:** capturados = analisados + descartados na fila
- **Método:** `pipeline.live` sobre `live_stream`
- **Entrada:** `{"rate_pps": 0, "packets": 100000, "payload": 200, "flows": 10, "protocol": "udp", "pattern": "constant"}`
- **Variáveis:** independentes `{"backpressure": "drop", "queue_packets": 1000}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** contabilidade fechada; perdas são registradas por estágio, sem serem ocultadas
- **Aceitação:** run.completed == true; live.unaccounted == 0
- **Medidas:** live.sent, live.captured, live.analyzed, live.dropped_queue, live.dropped_kernel, live.queue_high_water, memory.rss_peak_bytes, time.cpu_seconds, latency.samples
- **Timeout:** 180 s; **exige:** libpcap, userns

### LIV-041 — buffer de captura do kernel de 65536 B

- **Objetivo:** observar captura, perda e processamento sob tráfego controlado
- **Hipótese:** capturados = analisados + descartados na fila
- **Método:** `pipeline.live` sobre `live_stream`
- **Entrada:** `{"rate_pps": 0, "packets": 50000, "payload": 1400, "flows": 10, "protocol": "udp", "pattern": "constant"}`
- **Variáveis:** independentes `{"buffer_bytes": 65536}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** contabilidade fechada; perdas são registradas por estágio, sem serem ocultadas
- **Aceitação:** run.completed == true; live.unaccounted == 0
- **Medidas:** live.sent, live.captured, live.analyzed, live.dropped_queue, live.dropped_kernel, live.queue_high_water, memory.rss_peak_bytes, time.cpu_seconds, latency.samples
- **Timeout:** 180 s; **exige:** libpcap, userns

### LIV-042 — buffer de captura do kernel de 4194304 B

- **Objetivo:** observar captura, perda e processamento sob tráfego controlado
- **Hipótese:** capturados = analisados + descartados na fila
- **Método:** `pipeline.live` sobre `live_stream`
- **Entrada:** `{"rate_pps": 0, "packets": 50000, "payload": 1400, "flows": 10, "protocol": "udp", "pattern": "constant"}`
- **Variáveis:** independentes `{"buffer_bytes": 4194304}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** contabilidade fechada; perdas são registradas por estágio, sem serem ocultadas
- **Aceitação:** run.completed == true; live.unaccounted == 0
- **Medidas:** live.sent, live.captured, live.analyzed, live.dropped_queue, live.dropped_kernel, live.queue_high_water, memory.rss_peak_bytes, time.cpu_seconds, latency.samples
- **Timeout:** 180 s; **exige:** libpcap, userns

### LIV-043 — buffer de captura do kernel de 33554432 B

- **Objetivo:** observar captura, perda e processamento sob tráfego controlado
- **Hipótese:** capturados = analisados + descartados na fila
- **Método:** `pipeline.live` sobre `live_stream`
- **Entrada:** `{"rate_pps": 0, "packets": 50000, "payload": 1400, "flows": 10, "protocol": "udp", "pattern": "constant"}`
- **Variáveis:** independentes `{"buffer_bytes": 33554432}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** contabilidade fechada; perdas são registradas por estágio, sem serem ocultadas
- **Aceitação:** run.completed == true; live.unaccounted == 0
- **Medidas:** live.sent, live.captured, live.analyzed, live.dropped_queue, live.dropped_kernel, live.queue_high_water, memory.rss_peak_bytes, time.cpu_seconds, latency.samples
- **Timeout:** 180 s; **exige:** libpcap, userns

### LIV-044 — latência de diagnóstico ao vivo: dns.nxdomain

- **Objetivo:** observar captura, perda e processamento sob tráfego controlado
- **Hipótese:** capturados = analisados + descartados na fila
- **Método:** `pipeline.live` sobre `live_stream`
- **Entrada:** `{"rate_pps": 2000, "packets": 50000, "payload": 200, "flows": 10, "protocol": "dns", "pattern": "inject:dns.nxdomain"}`
- **Variáveis:** independentes `{"injected_rule": "dns.nxdomain"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** contabilidade fechada; perdas são registradas por estágio, sem serem ocultadas
- **Aceitação:** run.completed == true; live.unaccounted == 0; output.findings > 0
- **Medidas:** live.sent, live.captured, live.analyzed, live.dropped_queue, live.dropped_kernel, live.queue_high_water, memory.rss_peak_bytes, time.cpu_seconds, latency.samples, diagnostic.latency_seconds
- **Timeout:** 180 s; **exige:** libpcap, userns

### LIV-045 — latência de diagnóstico ao vivo: tcp.zero_window

- **Objetivo:** observar captura, perda e processamento sob tráfego controlado
- **Hipótese:** capturados = analisados + descartados na fila
- **Método:** `pipeline.live` sobre `live_stream`
- **Entrada:** `{"rate_pps": 2000, "packets": 50000, "payload": 200, "flows": 10, "protocol": "tcp", "pattern": "inject:tcp.zero_window"}`
- **Variáveis:** independentes `{"injected_rule": "tcp.zero_window"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** contabilidade fechada; perdas são registradas por estágio, sem serem ocultadas
- **Aceitação:** run.completed == true; live.unaccounted == 0; output.findings > 0
- **Medidas:** live.sent, live.captured, live.analyzed, live.dropped_queue, live.dropped_kernel, live.queue_high_water, memory.rss_peak_bytes, time.cpu_seconds, latency.samples, diagnostic.latency_seconds
- **Timeout:** 180 s; **exige:** libpcap, userns

### LIV-046 — latência de diagnóstico ao vivo: http.server_error

- **Objetivo:** observar captura, perda e processamento sob tráfego controlado
- **Hipótese:** capturados = analisados + descartados na fila
- **Método:** `pipeline.live` sobre `live_stream`
- **Entrada:** `{"rate_pps": 2000, "packets": 50000, "payload": 200, "flows": 10, "protocol": "http", "pattern": "inject:http.server_error"}`
- **Variáveis:** independentes `{"injected_rule": "http.server_error"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** contabilidade fechada; perdas são registradas por estágio, sem serem ocultadas
- **Aceitação:** run.completed == true; live.unaccounted == 0; output.findings > 0
- **Medidas:** live.sent, live.captured, live.analyzed, live.dropped_queue, live.dropped_kernel, live.queue_high_water, memory.rss_peak_bytes, time.cpu_seconds, latency.samples, diagnostic.latency_seconds
- **Timeout:** 180 s; **exige:** libpcap, userns

### LIV-047 — recuperação após rajada de 20000: fase estável posterior

- **Objetivo:** observar captura, perda e processamento sob tráfego controlado
- **Hipótese:** capturados = analisados + descartados na fila
- **Método:** `pipeline.live` sobre `live_stream`
- **Entrada:** `{"rate_pps": 2000, "packets": 40000, "payload": 200, "flows": 10, "protocol": "udp", "pattern": "burst_then_steady:20000"}`
- **Variáveis:** independentes `{"recovery_after": 20000}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** contabilidade fechada; perdas são registradas por estágio, sem serem ocultadas
- **Aceitação:** run.completed == true; live.unaccounted == 0
- **Medidas:** live.sent, live.captured, live.analyzed, live.dropped_queue, live.dropped_kernel, live.queue_high_water, memory.rss_peak_bytes, time.cpu_seconds, latency.samples, throughput.packets_per_second
- **Timeout:** 180 s; **exige:** libpcap, userns

### LIV-048 — recuperação após rajada de 50000: fase estável posterior

- **Objetivo:** observar captura, perda e processamento sob tráfego controlado
- **Hipótese:** capturados = analisados + descartados na fila
- **Método:** `pipeline.live` sobre `live_stream`
- **Entrada:** `{"rate_pps": 2000, "packets": 70000, "payload": 200, "flows": 10, "protocol": "udp", "pattern": "burst_then_steady:50000"}`
- **Variáveis:** independentes `{"recovery_after": 50000}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** contabilidade fechada; perdas são registradas por estágio, sem serem ocultadas
- **Aceitação:** run.completed == true; live.unaccounted == 0
- **Medidas:** live.sent, live.captured, live.analyzed, live.dropped_queue, live.dropped_kernel, live.queue_high_water, memory.rss_peak_bytes, time.cpu_seconds, latency.samples, throughput.packets_per_second
- **Timeout:** 180 s; **exige:** libpcap, userns

### LIV-049 — filtro BPF que aceita todo o tráfego gerado

- **Objetivo:** observar captura, perda e processamento sob tráfego controlado
- **Hipótese:** capturados = analisados + descartados na fila
- **Método:** `pipeline.live` sobre `live_stream`
- **Entrada:** `{"rate_pps": 5000, "packets": 50000, "payload": 200, "flows": 10, "protocol": "udp", "pattern": "constant"}`
- **Variáveis:** independentes `{"bpf": "udp"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** contabilidade fechada; perdas são registradas por estágio, sem serem ocultadas
- **Aceitação:** run.completed == true; live.unaccounted == 0; live.captured > 0
- **Medidas:** live.sent, live.captured, live.analyzed, live.dropped_queue, live.dropped_kernel, live.queue_high_water, memory.rss_peak_bytes, time.cpu_seconds, latency.samples
- **Timeout:** 180 s; **exige:** libpcap, userns

### LIV-050 — filtro BPF que rejeita todo o tráfego gerado

- **Objetivo:** observar captura, perda e processamento sob tráfego controlado
- **Hipótese:** capturados = analisados + descartados na fila
- **Método:** `pipeline.live` sobre `live_stream`
- **Entrada:** `{"rate_pps": 5000, "packets": 50000, "payload": 200, "flows": 10, "protocol": "udp", "pattern": "constant"}`
- **Variáveis:** independentes `{"bpf": "tcp port 1"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** contabilidade fechada; perdas são registradas por estágio, sem serem ocultadas
- **Aceitação:** run.completed == true; live.unaccounted == 0; live.captured == 0
- **Medidas:** live.sent, live.captured, live.analyzed, live.dropped_queue, live.dropped_kernel, live.queue_high_water, memory.rss_peak_bytes, time.cpu_seconds, latency.samples
- **Timeout:** 180 s; **exige:** libpcap, userns

## LAT — Latência

### LAT-001 — pacote até análise ao vivo, udp a 1000 pps

- **Objetivo:** distribuição de latência por pacote
- **Método:** `pipeline.live` sobre `live_stream`
- **Entrada:** `{"rate_pps": 1000, "packets": 20000, "payload": 200, "flows": 10, "protocol": "udp", "pattern": "constant"}`
- **Variáveis:** independentes `{"protocol": "udp", "rate_pps": 1000}`; controladas `{"seed": 20261231, "sample_unit": "pacote", "timer": "perf_counter"}`
- **Esperado:** distribuição completa registrada (mín, p50, p90, p95, p99, máx)
- **Aceitação:** run.completed == true; latency.count > 1
- **Medidas:** latency.samples, time.cpu_seconds
- **Timeout:** 300 s; **exige:** libpcap, userns

### LAT-002 — pacote até análise ao vivo, udp a 10000 pps

- **Objetivo:** distribuição de latência por pacote
- **Método:** `pipeline.live` sobre `live_stream`
- **Entrada:** `{"rate_pps": 10000, "packets": 20000, "payload": 200, "flows": 10, "protocol": "udp", "pattern": "constant"}`
- **Variáveis:** independentes `{"protocol": "udp", "rate_pps": 10000}`; controladas `{"seed": 20261231, "sample_unit": "pacote", "timer": "perf_counter"}`
- **Esperado:** distribuição completa registrada (mín, p50, p90, p95, p99, máx)
- **Aceitação:** run.completed == true; latency.count > 1
- **Medidas:** latency.samples, time.cpu_seconds
- **Timeout:** 300 s; **exige:** libpcap, userns

### LAT-003 — pacote até análise ao vivo, tcp a 1000 pps

- **Objetivo:** distribuição de latência por pacote
- **Método:** `pipeline.live` sobre `live_stream`
- **Entrada:** `{"rate_pps": 1000, "packets": 20000, "payload": 200, "flows": 10, "protocol": "tcp", "pattern": "constant"}`
- **Variáveis:** independentes `{"protocol": "tcp", "rate_pps": 1000}`; controladas `{"seed": 20261231, "sample_unit": "pacote", "timer": "perf_counter"}`
- **Esperado:** distribuição completa registrada (mín, p50, p90, p95, p99, máx)
- **Aceitação:** run.completed == true; latency.count > 1
- **Medidas:** latency.samples, time.cpu_seconds
- **Timeout:** 300 s; **exige:** libpcap, userns

### LAT-004 — pacote até análise ao vivo, tcp a 10000 pps

- **Objetivo:** distribuição de latência por pacote
- **Método:** `pipeline.live` sobre `live_stream`
- **Entrada:** `{"rate_pps": 10000, "packets": 20000, "payload": 200, "flows": 10, "protocol": "tcp", "pattern": "constant"}`
- **Variáveis:** independentes `{"protocol": "tcp", "rate_pps": 10000}`; controladas `{"seed": 20261231, "sample_unit": "pacote", "timer": "perf_counter"}`
- **Esperado:** distribuição completa registrada (mín, p50, p90, p95, p99, máx)
- **Aceitação:** run.completed == true; latency.count > 1
- **Medidas:** latency.samples, time.cpu_seconds
- **Timeout:** 300 s; **exige:** libpcap, userns

### LAT-005 — feed por pacote, 1 fluxo

- **Objetivo:** distribuição de latência por pacote
- **Método:** `analyze.incremental` sobre `tcp_bulk`
- **Entrada:** `{"connections": 1, "segments": 20000, "payload": 1448, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"flows": 1}`; controladas `{"seed": 20261231, "sample_unit": "pacote", "timer": "perf_counter"}`
- **Esperado:** distribuição completa registrada (mín, p50, p90, p95, p99, máx)
- **Aceitação:** run.completed == true; latency.count > 1
- **Medidas:** latency.samples, time.cpu_seconds
- **Timeout:** 300 s; **exige:** nada além do Python

### LAT-006 — construção de fluxos, 1 fluxo

- **Objetivo:** distribuição de latência por captura
- **Método:** `flows.build` sobre `tcp_bulk`
- **Entrada:** `{"connections": 1, "segments": 20000, "payload": 1448, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"flows": 1, "stage": "flow"}`; controladas `{"seed": 20261231, "sample_unit": "captura", "timer": "perf_counter"}`
- **Esperado:** distribuição completa registrada (mín, p50, p90, p95, p99, máx)
- **Aceitação:** run.completed == true; latency.count > 1
- **Medidas:** latency.samples, time.cpu_seconds
- **Timeout:** 300 s; **exige:** nada além do Python

### LAT-007 — feed por pacote, 10 mil fluxos

- **Objetivo:** distribuição de latência por pacote
- **Método:** `analyze.incremental` sobre `tcp_bulk`
- **Entrada:** `{"connections": 10000, "segments": 2, "payload": 1448, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"flows": 10000}`; controladas `{"seed": 20261231, "sample_unit": "pacote", "timer": "perf_counter"}`
- **Esperado:** distribuição completa registrada (mín, p50, p90, p95, p99, máx)
- **Aceitação:** run.completed == true; latency.count > 1
- **Medidas:** latency.samples, time.cpu_seconds
- **Timeout:** 300 s; **exige:** nada além do Python

### LAT-008 — construção de fluxos, 10 mil fluxos

- **Objetivo:** distribuição de latência por captura
- **Método:** `flows.build` sobre `tcp_bulk`
- **Entrada:** `{"connections": 10000, "segments": 2, "payload": 1448, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"flows": 10000, "stage": "flow"}`; controladas `{"seed": 20261231, "sample_unit": "captura", "timer": "perf_counter"}`
- **Esperado:** distribuição completa registrada (mín, p50, p90, p95, p99, máx)
- **Aceitação:** run.completed == true; latency.count > 1
- **Medidas:** latency.samples, time.cpu_seconds
- **Timeout:** 300 s; **exige:** nada além do Python

### LAT-009 — reassembly por segmento: em ordem

- **Objetivo:** distribuição de latência por segmento
- **Método:** `reassembly.feed` sobre `tcp_impaired`
- **Entrada:** `{"connections": 20, "segments": 1000, "retransmit_pct": 0, "reorder_pct": 0, "loss_pct": 0}`
- **Variáveis:** independentes `{"impairment": "em ordem"}`; controladas `{"seed": 20261231, "sample_unit": "segmento", "timer": "perf_counter"}`
- **Esperado:** distribuição completa registrada (mín, p50, p90, p95, p99, máx)
- **Aceitação:** run.completed == true; latency.count > 1
- **Medidas:** latency.samples, time.cpu_seconds
- **Timeout:** 300 s; **exige:** nada além do Python

### LAT-010 — reassembly por segmento: reenvios

- **Objetivo:** distribuição de latência por segmento
- **Método:** `reassembly.feed` sobre `tcp_impaired`
- **Entrada:** `{"connections": 20, "segments": 1000, "retransmit_pct": 10, "reorder_pct": 0, "loss_pct": 0}`
- **Variáveis:** independentes `{"impairment": "reenvios"}`; controladas `{"seed": 20261231, "sample_unit": "segmento", "timer": "perf_counter"}`
- **Esperado:** distribuição completa registrada (mín, p50, p90, p95, p99, máx)
- **Aceitação:** run.completed == true; latency.count > 1
- **Medidas:** latency.samples, time.cpu_seconds
- **Timeout:** 300 s; **exige:** nada além do Python

### LAT-011 — reassembly por segmento: reordenado

- **Objetivo:** distribuição de latência por segmento
- **Método:** `reassembly.feed` sobre `tcp_impaired`
- **Entrada:** `{"connections": 20, "segments": 1000, "retransmit_pct": 0, "reorder_pct": 20, "loss_pct": 0}`
- **Variáveis:** independentes `{"impairment": "reordenado"}`; controladas `{"seed": 20261231, "sample_unit": "segmento", "timer": "perf_counter"}`
- **Esperado:** distribuição completa registrada (mín, p50, p90, p95, p99, máx)
- **Aceitação:** run.completed == true; latency.count > 1
- **Medidas:** latency.samples, time.cpu_seconds
- **Timeout:** 300 s; **exige:** nada além do Python

### LAT-012 — reassembly por segmento: com lacunas

- **Objetivo:** distribuição de latência por segmento
- **Método:** `reassembly.feed` sobre `tcp_impaired`
- **Entrada:** `{"connections": 20, "segments": 1000, "retransmit_pct": 0, "reorder_pct": 0, "loss_pct": 1}`
- **Variáveis:** independentes `{"impairment": "com lacunas"}`; controladas `{"seed": 20261231, "sample_unit": "segmento", "timer": "perf_counter"}`
- **Esperado:** distribuição completa registrada (mín, p50, p90, p95, p99, máx)
- **Aceitação:** run.completed == true; latency.count > 1
- **Medidas:** latency.samples, time.cpu_seconds
- **Timeout:** 300 s; **exige:** nada além do Python

### LAT-013 — dissecação de pacote UDP IPv4

- **Objetivo:** distribuição de latência por pacote
- **Método:** `dissect.packets` sobre `udp_datagrams`
- **Entrada:** `{"datagrams": 20000, "payload": 100, "flows": 10, "ip_version": 4}`
- **Variáveis:** independentes `{"protocol": "udp4"}`; controladas `{"seed": 20261231, "sample_unit": "pacote", "timer": "perf_counter"}`
- **Esperado:** distribuição completa registrada (mín, p50, p90, p95, p99, máx)
- **Aceitação:** run.completed == true; latency.count > 1
- **Medidas:** latency.samples, time.cpu_seconds
- **Timeout:** 300 s; **exige:** nada além do Python

### LAT-014 — dissecação de pacote UDP IPv6

- **Objetivo:** distribuição de latência por pacote
- **Método:** `dissect.packets` sobre `udp_datagrams`
- **Entrada:** `{"datagrams": 20000, "payload": 100, "flows": 10, "ip_version": 6}`
- **Variáveis:** independentes `{"protocol": "udp6"}`; controladas `{"seed": 20261231, "sample_unit": "pacote", "timer": "perf_counter"}`
- **Esperado:** distribuição completa registrada (mín, p50, p90, p95, p99, máx)
- **Aceitação:** run.completed == true; latency.count > 1
- **Medidas:** latency.samples, time.cpu_seconds
- **Timeout:** 300 s; **exige:** nada além do Python

### LAT-015 — conclusão de transação DNS sobre udp

- **Objetivo:** distribuição de latência por transação
- **Método:** `analyze.incremental` sobre `dns_exchanges`
- **Entrada:** `{"transactions": 5000, "answers": 2, "transport": "udp"}`
- **Variáveis:** independentes `{"dns_transport": "udp"}`; controladas `{"seed": 20261231, "sample_unit": "transação", "timer": "perf_counter"}`
- **Esperado:** distribuição completa registrada (mín, p50, p90, p95, p99, máx)
- **Aceitação:** run.completed == true; latency.count > 1
- **Medidas:** latency.samples, time.cpu_seconds
- **Timeout:** 300 s; **exige:** nada além do Python

### LAT-016 — conclusão de transação DNS sobre tcp

- **Objetivo:** distribuição de latência por transação
- **Método:** `analyze.incremental` sobre `dns_exchanges`
- **Entrada:** `{"transactions": 5000, "answers": 2, "transport": "tcp"}`
- **Variáveis:** independentes `{"dns_transport": "tcp"}`; controladas `{"seed": 20261231, "sample_unit": "transação", "timer": "perf_counter"}`
- **Esperado:** distribuição completa registrada (mín, p50, p90, p95, p99, máx)
- **Aceitação:** run.completed == true; latency.count > 1
- **Medidas:** latency.samples, time.cpu_seconds
- **Timeout:** 300 s; **exige:** nada além do Python

### LAT-017 — dissecação DNS com 1 respostas

- **Objetivo:** distribuição de latência por pacote
- **Método:** `dissect.packets` sobre `dns_exchanges`
- **Entrada:** `{"transactions": 5000, "answers": 1, "transport": "udp"}`
- **Variáveis:** independentes `{"answers": 1}`; controladas `{"seed": 20261231, "sample_unit": "pacote", "timer": "perf_counter"}`
- **Esperado:** distribuição completa registrada (mín, p50, p90, p95, p99, máx)
- **Aceitação:** run.completed == true; latency.count > 1
- **Medidas:** latency.samples, time.cpu_seconds
- **Timeout:** 300 s; **exige:** nada além do Python

### LAT-018 — dissecação DNS com 30 respostas

- **Objetivo:** distribuição de latência por pacote
- **Método:** `dissect.packets` sobre `dns_exchanges`
- **Entrada:** `{"transactions": 5000, "answers": 30, "transport": "udp"}`
- **Variáveis:** independentes `{"answers": 30}`; controladas `{"seed": 20261231, "sample_unit": "pacote", "timer": "perf_counter"}`
- **Esperado:** distribuição completa registrada (mín, p50, p90, p95, p99, máx)
- **Aceitação:** run.completed == true; latency.count > 1
- **Medidas:** latency.samples, time.cpu_seconds
- **Timeout:** 300 s; **exige:** nada além do Python

### LAT-019 — dissecação de stream HTTP com corpo de 100 B

- **Objetivo:** distribuição de latência por stream
- **Método:** `dissect.stream` sobre `http_exchanges`
- **Entrada:** `{"connections": 100, "requests": 1, "body": 100, "framing": "content-length", "status": 200}`
- **Variáveis:** independentes `{"body": 100}`; controladas `{"seed": 20261231, "sample_unit": "stream", "timer": "perf_counter"}`
- **Esperado:** distribuição completa registrada (mín, p50, p90, p95, p99, máx)
- **Aceitação:** run.completed == true; latency.count > 1
- **Medidas:** latency.samples, time.cpu_seconds
- **Timeout:** 300 s; **exige:** nada além do Python

### LAT-020 — dissecação de stream HTTP com corpo de 1000000 B

- **Objetivo:** distribuição de latência por stream
- **Método:** `dissect.stream` sobre `http_exchanges`
- **Entrada:** `{"connections": 100, "requests": 1, "body": 1000000, "framing": "content-length", "status": 200}`
- **Variáveis:** independentes `{"body": 1000000}`; controladas `{"seed": 20261231, "sample_unit": "stream", "timer": "perf_counter"}`
- **Esperado:** distribuição completa registrada (mín, p50, p90, p95, p99, máx)
- **Aceitação:** run.completed == true; latency.count > 1
- **Medidas:** latency.samples, time.cpu_seconds
- **Timeout:** 300 s; **exige:** nada além do Python

### LAT-021 — dissecação de stream HTTP com 100 requisições em pipeline

- **Objetivo:** distribuição de latência por stream
- **Método:** `dissect.stream` sobre `http_exchanges`
- **Entrada:** `{"connections": 100, "requests": 100, "body": 100, "framing": "content-length", "status": 200}`
- **Variáveis:** independentes `{"requests": 100}`; controladas `{"seed": 20261231, "sample_unit": "stream", "timer": "perf_counter"}`
- **Esperado:** distribuição completa registrada (mín, p50, p90, p95, p99, máx)
- **Aceitação:** run.completed == true; latency.count > 1
- **Medidas:** latency.samples, time.cpu_seconds
- **Timeout:** 300 s; **exige:** nada além do Python

### LAT-022 — dissecação de stream TLS 1.2

- **Objetivo:** distribuição de latência por stream
- **Método:** `dissect.stream` sobre `tls_handshakes`
- **Entrada:** `{"sessions": 2000, "version": "1.2", "extensions": "sni,alpn"}`
- **Variáveis:** independentes `{"tls_version": "1.2"}`; controladas `{"seed": 20261231, "sample_unit": "stream", "timer": "perf_counter"}`
- **Esperado:** distribuição completa registrada (mín, p50, p90, p95, p99, máx)
- **Aceitação:** run.completed == true; latency.count > 1
- **Medidas:** latency.samples, time.cpu_seconds
- **Timeout:** 300 s; **exige:** nada além do Python

### LAT-023 — dissecação de stream TLS 1.3

- **Objetivo:** distribuição de latência por stream
- **Método:** `dissect.stream` sobre `tls_handshakes`
- **Entrada:** `{"sessions": 2000, "version": "1.3", "extensions": "sni,alpn"}`
- **Variáveis:** independentes `{"tls_version": "1.3"}`; controladas `{"seed": 20261231, "sample_unit": "stream", "timer": "perf_counter"}`
- **Esperado:** distribuição completa registrada (mín, p50, p90, p95, p99, máx)
- **Aceitação:** run.completed == true; latency.count > 1
- **Medidas:** latency.samples, time.cpu_seconds
- **Timeout:** 300 s; **exige:** nada além do Python

### LAT-024 — produção de diagnóstico com 1% de conexões anômalas

- **Objetivo:** distribuição de latência por stream
- **Método:** `diagnostics.evaluate` sobre `event_rich`
- **Entrada:** `{"connections": 5000, "event_pct": 1}`
- **Variáveis:** independentes `{"event_pct": 1}`; controladas `{"seed": 20261231, "sample_unit": "stream", "timer": "perf_counter"}`
- **Esperado:** distribuição completa registrada (mín, p50, p90, p95, p99, máx)
- **Aceitação:** run.completed == true; latency.count > 1
- **Medidas:** latency.samples, time.cpu_seconds
- **Timeout:** 300 s; **exige:** nada além do Python

### LAT-025 — produção de diagnóstico com 50% de conexões anômalas

- **Objetivo:** distribuição de latência por stream
- **Método:** `diagnostics.evaluate` sobre `event_rich`
- **Entrada:** `{"connections": 5000, "event_pct": 50}`
- **Variáveis:** independentes `{"event_pct": 50}`; controladas `{"seed": 20261231, "sample_unit": "stream", "timer": "perf_counter"}`
- **Esperado:** distribuição completa registrada (mín, p50, p90, p95, p99, máx)
- **Aceitação:** run.completed == true; latency.count > 1
- **Medidas:** latency.samples, time.cpu_seconds
- **Timeout:** 300 s; **exige:** nada além do Python

### LAT-026 — transformação por registro: log1p

- **Objetivo:** distribuição de latência por registro
- **Método:** `pre.transform` sobre `pipeline_spec`
- **Entrada:** `{"records": 20000, "fields": 4, "chain": "log1p"}`
- **Variáveis:** independentes `{"chain": "log1p"}`; controladas `{"seed": 20261231, "sample_unit": "registro", "timer": "perf_counter"}`
- **Esperado:** distribuição completa registrada (mín, p50, p90, p95, p99, máx)
- **Aceitação:** run.completed == true; latency.count > 1
- **Medidas:** latency.samples, time.cpu_seconds
- **Timeout:** 300 s; **exige:** nada além do Python

### LAT-027 — transformação por registro: standard

- **Objetivo:** distribuição de latência por registro
- **Método:** `pre.transform` sobre `pipeline_spec`
- **Entrada:** `{"records": 20000, "fields": 4, "chain": "standard"}`
- **Variáveis:** independentes `{"chain": "standard"}`; controladas `{"seed": 20261231, "sample_unit": "registro", "timer": "perf_counter"}`
- **Esperado:** distribuição completa registrada (mín, p50, p90, p95, p99, máx)
- **Aceitação:** run.completed == true; latency.count > 1
- **Medidas:** latency.samples, time.cpu_seconds
- **Timeout:** 300 s; **exige:** nada além do Python

### LAT-028 — transformação por registro: robust

- **Objetivo:** distribuição de latência por registro
- **Método:** `pre.transform` sobre `pipeline_spec`
- **Entrada:** `{"records": 20000, "fields": 4, "chain": "robust"}`
- **Variáveis:** independentes `{"chain": "robust"}`; controladas `{"seed": 20261231, "sample_unit": "registro", "timer": "perf_counter"}`
- **Esperado:** distribuição completa registrada (mín, p50, p90, p95, p99, máx)
- **Aceitação:** run.completed == true; latency.count > 1
- **Medidas:** latency.samples, time.cpu_seconds
- **Timeout:** 300 s; **exige:** nada além do Python

### LAT-029 — transformação por registro: minmax

- **Objetivo:** distribuição de latência por registro
- **Método:** `pre.transform` sobre `pipeline_spec`
- **Entrada:** `{"records": 20000, "fields": 4, "chain": "minmax"}`
- **Variáveis:** independentes `{"chain": "minmax"}`; controladas `{"seed": 20261231, "sample_unit": "registro", "timer": "perf_counter"}`
- **Esperado:** distribuição completa registrada (mín, p50, p90, p95, p99, máx)
- **Aceitação:** run.completed == true; latency.count > 1
- **Medidas:** latency.samples, time.cpu_seconds
- **Timeout:** 300 s; **exige:** nada além do Python

### LAT-030 — transformação por registro: log1p,robust

- **Objetivo:** distribuição de latência por registro
- **Método:** `pre.transform` sobre `pipeline_spec`
- **Entrada:** `{"records": 20000, "fields": 4, "chain": "log1p,robust"}`
- **Variáveis:** independentes `{"chain": "log1p,robust"}`; controladas `{"seed": 20261231, "sample_unit": "registro", "timer": "perf_counter"}`
- **Esperado:** distribuição completa registrada (mín, p50, p90, p95, p99, máx)
- **Aceitação:** run.completed == true; latency.count > 1
- **Medidas:** latency.samples, time.cpu_seconds
- **Timeout:** 300 s; **exige:** nada além do Python

### LAT-031 — transformação inversa por registro

- **Objetivo:** distribuição de latência por registro
- **Método:** `pre.inverse` sobre `pipeline_spec`
- **Entrada:** `{"records": 20000, "fields": 4, "chain": "log1p,standard"}`
- **Variáveis:** independentes `{"direction": "inverse"}`; controladas `{"seed": 20261231, "sample_unit": "registro", "timer": "perf_counter"}`
- **Esperado:** distribuição completa registrada (mín, p50, p90, p95, p99, máx)
- **Aceitação:** run.completed == true; latency.count > 1
- **Medidas:** latency.samples, time.cpu_seconds
- **Timeout:** 300 s; **exige:** nada além do Python

### LAT-032 — execução do ajuste com 100 registros

- **Objetivo:** distribuição de latência por ajuste
- **Método:** `pre.fit` sobre `pipeline_spec`
- **Entrada:** `{"records": 100, "fields": 4, "chain": "log1p,robust"}`
- **Variáveis:** independentes `{"fit_records": 100}`; controladas `{"seed": 20261231, "sample_unit": "ajuste", "timer": "perf_counter"}`
- **Esperado:** distribuição completa registrada (mín, p50, p90, p95, p99, máx)
- **Aceitação:** run.completed == true; latency.count > 1
- **Medidas:** latency.samples, time.cpu_seconds
- **Timeout:** 300 s; **exige:** nada além do Python

### LAT-033 — execução do ajuste com 100000 registros

- **Objetivo:** distribuição de latência por ajuste
- **Método:** `pre.fit` sobre `pipeline_spec`
- **Entrada:** `{"records": 100000, "fields": 4, "chain": "log1p,robust"}`
- **Variáveis:** independentes `{"fit_records": 100000}`; controladas `{"seed": 20261231, "sample_unit": "ajuste", "timer": "perf_counter"}`
- **Esperado:** distribuição completa registrada (mín, p50, p90, p95, p99, máx)
- **Aceitação:** run.completed == true; latency.count > 1
- **Medidas:** latency.samples, time.cpu_seconds
- **Timeout:** 300 s; **exige:** nada além do Python

### LAT-034 — serialização de pipeline: write

- **Objetivo:** distribuição de latência por documento
- **Método:** `pre.serialize` sobre `pipeline_spec`
- **Entrada:** `{"records": 1000, "fields": 64, "chain": "log1p,robust"}`
- **Variáveis:** independentes `{"action": "write"}`; controladas `{"seed": 20261231, "sample_unit": "documento", "timer": "perf_counter"}`
- **Esperado:** distribuição completa registrada (mín, p50, p90, p95, p99, máx)
- **Aceitação:** run.completed == true; latency.count > 1
- **Medidas:** latency.samples, time.cpu_seconds
- **Timeout:** 300 s; **exige:** nada além do Python

### LAT-035 — serialização de pipeline: load

- **Objetivo:** distribuição de latência por documento
- **Método:** `pre.serialize` sobre `pipeline_spec`
- **Entrada:** `{"records": 1000, "fields": 64, "chain": "log1p,robust"}`
- **Variáveis:** independentes `{"action": "load"}`; controladas `{"seed": 20261231, "sample_unit": "documento", "timer": "perf_counter"}`
- **Esperado:** distribuição completa registrada (mín, p50, p90, p95, p99, máx)
- **Aceitação:** run.completed == true; latency.count > 1
- **Medidas:** latency.samples, time.cpu_seconds
- **Timeout:** 300 s; **exige:** nada além do Python

### LAT-036 — geração de relatório com 10 achados

- **Objetivo:** distribuição de latência por relatório
- **Método:** `report.build` sobre `report_input`
- **Entrada:** `{"findings": 10, "flows": 10}`
- **Variáveis:** independentes `{"size": 10}`; controladas `{"seed": 20261231, "sample_unit": "relatório", "timer": "perf_counter"}`
- **Esperado:** distribuição completa registrada (mín, p50, p90, p95, p99, máx)
- **Aceitação:** run.completed == true; latency.count > 1
- **Medidas:** latency.samples, time.cpu_seconds
- **Timeout:** 300 s; **exige:** nada além do Python

### LAT-037 — exportação JSON com 10 achados

- **Objetivo:** distribuição de latência por relatório
- **Método:** `report.render` sobre `report_input`
- **Entrada:** `{"findings": 10, "flows": 10}`
- **Variáveis:** independentes `{"size": 10, "output_format": "json"}`; controladas `{"seed": 20261231, "sample_unit": "relatório", "timer": "perf_counter"}`
- **Esperado:** distribuição completa registrada (mín, p50, p90, p95, p99, máx)
- **Aceitação:** run.completed == true; latency.count > 1
- **Medidas:** latency.samples, time.cpu_seconds
- **Timeout:** 300 s; **exige:** nada além do Python

### LAT-038 — exportação CSV com 10 achados

- **Objetivo:** distribuição de latência por relatório
- **Método:** `report.render` sobre `report_input`
- **Entrada:** `{"findings": 10, "flows": 10}`
- **Variáveis:** independentes `{"size": 10, "output_format": "csv"}`; controladas `{"seed": 20261231, "sample_unit": "relatório", "timer": "perf_counter"}`
- **Esperado:** distribuição completa registrada (mín, p50, p90, p95, p99, máx)
- **Aceitação:** run.completed == true; latency.count > 1
- **Medidas:** latency.samples, time.cpu_seconds
- **Timeout:** 300 s; **exige:** nada além do Python

### LAT-039 — geração de relatório com 10000 achados

- **Objetivo:** distribuição de latência por relatório
- **Método:** `report.build` sobre `report_input`
- **Entrada:** `{"findings": 10000, "flows": 10000}`
- **Variáveis:** independentes `{"size": 10000}`; controladas `{"seed": 20261231, "sample_unit": "relatório", "timer": "perf_counter"}`
- **Esperado:** distribuição completa registrada (mín, p50, p90, p95, p99, máx)
- **Aceitação:** run.completed == true; latency.count > 1
- **Medidas:** latency.samples, time.cpu_seconds
- **Timeout:** 300 s; **exige:** nada além do Python

### LAT-040 — exportação JSON com 10000 achados

- **Objetivo:** distribuição de latência por relatório
- **Método:** `report.render` sobre `report_input`
- **Entrada:** `{"findings": 10000, "flows": 10000}`
- **Variáveis:** independentes `{"size": 10000, "output_format": "json"}`; controladas `{"seed": 20261231, "sample_unit": "relatório", "timer": "perf_counter"}`
- **Esperado:** distribuição completa registrada (mín, p50, p90, p95, p99, máx)
- **Aceitação:** run.completed == true; latency.count > 1
- **Medidas:** latency.samples, time.cpu_seconds
- **Timeout:** 300 s; **exige:** nada além do Python

### LAT-041 — exportação CSV com 10000 achados

- **Objetivo:** distribuição de latência por relatório
- **Método:** `report.render` sobre `report_input`
- **Entrada:** `{"findings": 10000, "flows": 10000}`
- **Variáveis:** independentes `{"size": 10000, "output_format": "csv"}`; controladas `{"seed": 20261231, "sample_unit": "relatório", "timer": "perf_counter"}`
- **Esperado:** distribuição completa registrada (mín, p50, p90, p95, p99, máx)
- **Aceitação:** run.completed == true; latency.count > 1
- **Medidas:** latency.samples, time.cpu_seconds
- **Timeout:** 300 s; **exige:** nada além do Python

### LAT-042 — processo completo CLI, 100 segmentos (inclui partida)

- **Objetivo:** distribuição de latência por processo
- **Método:** `cli.monitor` sobre `tcp_bulk`
- **Entrada:** `{"connections": 1, "segments": 100, "payload": 1448, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"cli_segments": 100}`; controladas `{"seed": 20261231, "sample_unit": "processo", "timer": "perf_counter"}`
- **Esperado:** distribuição completa registrada (mín, p50, p90, p95, p99, máx)
- **Aceitação:** run.completed == true; latency.count > 1
- **Medidas:** latency.samples, time.cpu_seconds
- **Timeout:** 300 s; **exige:** nada além do Python

### LAT-043 — processo completo CLI, 20000 segmentos (inclui partida)

- **Objetivo:** distribuição de latência por processo
- **Método:** `cli.monitor` sobre `tcp_bulk`
- **Entrada:** `{"connections": 1, "segments": 20000, "payload": 1448, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"cli_segments": 20000}`; controladas `{"seed": 20261231, "sample_unit": "processo", "timer": "perf_counter"}`
- **Esperado:** distribuição completa registrada (mín, p50, p90, p95, p99, máx)
- **Aceitação:** run.completed == true; latency.count > 1
- **Medidas:** latency.samples, time.cpu_seconds
- **Timeout:** 300 s; **exige:** nada além do Python

### LAT-044 — agregação de fluxos por port

- **Objetivo:** distribuição de latência por agregação
- **Método:** `flows.aggregate` sobre `many_hosts`
- **Entrada:** `{"hosts": 2000, "flows_per_host": 5}`
- **Variáveis:** independentes `{"group_by": "port"}`; controladas `{"seed": 20261231, "sample_unit": "agregação", "timer": "perf_counter"}`
- **Esperado:** distribuição completa registrada (mín, p50, p90, p95, p99, máx)
- **Aceitação:** run.completed == true; latency.count > 1
- **Medidas:** latency.samples, time.cpu_seconds
- **Timeout:** 300 s; **exige:** nada além do Python

### LAT-045 — agregação de fluxos por interval

- **Objetivo:** distribuição de latência por agregação
- **Método:** `flows.aggregate` sobre `many_hosts`
- **Entrada:** `{"hosts": 2000, "flows_per_host": 5}`
- **Variáveis:** independentes `{"group_by": "interval"}`; controladas `{"seed": 20261231, "sample_unit": "agregação", "timer": "perf_counter"}`
- **Esperado:** distribuição completa registrada (mín, p50, p90, p95, p99, máx)
- **Aceitação:** run.completed == true; latency.count > 1
- **Medidas:** latency.samples, time.cpu_seconds
- **Timeout:** 300 s; **exige:** nada além do Python

### LAT-046 — execução do pipeline em replay, fila de 100

- **Objetivo:** distribuição de latência por execução
- **Método:** `pipeline.replay` sobre `tcp_bulk`
- **Entrada:** `{"connections": 1, "segments": 20000, "payload": 1448, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"queue_packets": 100}`; controladas `{"seed": 20261231, "sample_unit": "execução", "timer": "perf_counter"}`
- **Esperado:** distribuição completa registrada (mín, p50, p90, p95, p99, máx)
- **Aceitação:** run.completed == true; latency.count > 1
- **Medidas:** latency.samples, time.cpu_seconds
- **Timeout:** 300 s; **exige:** nada além do Python

### LAT-047 — execução do pipeline em replay, fila de 20000

- **Objetivo:** distribuição de latência por execução
- **Método:** `pipeline.replay` sobre `tcp_bulk`
- **Entrada:** `{"connections": 1, "segments": 20000, "payload": 1448, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"queue_packets": 20000}`; controladas `{"seed": 20261231, "sample_unit": "execução", "timer": "perf_counter"}`
- **Esperado:** distribuição completa registrada (mín, p50, p90, p95, p99, máx)
- **Aceitação:** run.completed == true; latency.count > 1
- **Medidas:** latency.samples, time.cpu_seconds
- **Timeout:** 300 s; **exige:** nada além do Python

### LAT-048 — gravação por pacote em PCAP

- **Objetivo:** distribuição de latência por pacote
- **Método:** `capture.write` sobre `tcp_bulk`
- **Entrada:** `{"connections": 1, "segments": 20000, "payload": 1448, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"write_format": "pcap"}`; controladas `{"seed": 20261231, "sample_unit": "pacote", "timer": "perf_counter"}`
- **Esperado:** distribuição completa registrada (mín, p50, p90, p95, p99, máx)
- **Aceitação:** run.completed == true; latency.count > 1
- **Medidas:** latency.samples, time.cpu_seconds
- **Timeout:** 300 s; **exige:** nada além do Python

### LAT-049 — gravação por pacote em PCAPNG

- **Objetivo:** distribuição de latência por pacote
- **Método:** `capture.write` sobre `tcp_bulk`
- **Entrada:** `{"connections": 1, "segments": 20000, "payload": 1448, "ip_version": 4, "format": "pcapng"}`
- **Variáveis:** independentes `{"write_format": "pcapng"}`; controladas `{"seed": 20261231, "sample_unit": "pacote", "timer": "perf_counter"}`
- **Esperado:** distribuição completa registrada (mín, p50, p90, p95, p99, máx)
- **Aceitação:** run.completed == true; latency.count > 1
- **Medidas:** latency.samples, time.cpu_seconds
- **Timeout:** 300 s; **exige:** nada além do Python

### LAT-050 — conversão de linha JSONL em registro

- **Objetivo:** distribuição de latência por linha
- **Método:** `pre.records` sobre `records`
- **Entrada:** `{"records": 20000, "distribution": "lognormal"}`
- **Variáveis:** independentes `{"stage": "records"}`; controladas `{"seed": 20261231, "sample_unit": "linha", "timer": "perf_counter"}`
- **Esperado:** distribuição completa registrada (mín, p50, p90, p95, p99, máx)
- **Aceitação:** run.completed == true; latency.count > 1
- **Medidas:** latency.samples, time.cpu_seconds
- **Timeout:** 300 s; **exige:** nada além do Python

## SCA — Escalabilidade

### SCA-001 — tamanho da captura em segmentos de um fluxo: nível 2000

- **Objetivo:** medir como tempo e memória respondem a: tamanho da captura em segmentos de um fluxo
- **Hipótese:** crescimento no máximo linear na dimensão variada
- **Método:** `analyze.capture` sobre `tcp_bulk`
- **Entrada:** `{"connections": 1, "segments": 2000, "payload": 512, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"dimension": "tamanho da captura em segmentos de um fluxo", "level": 2000}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** execução concluída; o expoente é estimado na análise, sobre os cinco níveis
- **Aceitação:** run.completed == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second, memory.growth_bytes_per_unit
- **Timeout:** 900 s; **exige:** nada além do Python

### SCA-002 — tamanho da captura em segmentos de um fluxo: nível 8000

- **Objetivo:** medir como tempo e memória respondem a: tamanho da captura em segmentos de um fluxo
- **Hipótese:** crescimento no máximo linear na dimensão variada
- **Método:** `analyze.capture` sobre `tcp_bulk`
- **Entrada:** `{"connections": 1, "segments": 8000, "payload": 512, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"dimension": "tamanho da captura em segmentos de um fluxo", "level": 8000}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** execução concluída; o expoente é estimado na análise, sobre os cinco níveis
- **Aceitação:** run.completed == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second, memory.growth_bytes_per_unit
- **Timeout:** 900 s; **exige:** nada além do Python

### SCA-003 — tamanho da captura em segmentos de um fluxo: nível 32000

- **Objetivo:** medir como tempo e memória respondem a: tamanho da captura em segmentos de um fluxo
- **Hipótese:** crescimento no máximo linear na dimensão variada
- **Método:** `analyze.capture` sobre `tcp_bulk`
- **Entrada:** `{"connections": 1, "segments": 32000, "payload": 512, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"dimension": "tamanho da captura em segmentos de um fluxo", "level": 32000}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** execução concluída; o expoente é estimado na análise, sobre os cinco níveis
- **Aceitação:** run.completed == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second, memory.growth_bytes_per_unit
- **Timeout:** 900 s; **exige:** nada além do Python

### SCA-004 — tamanho da captura em segmentos de um fluxo: nível 128000

- **Objetivo:** medir como tempo e memória respondem a: tamanho da captura em segmentos de um fluxo
- **Hipótese:** crescimento no máximo linear na dimensão variada
- **Método:** `analyze.capture` sobre `tcp_bulk`
- **Entrada:** `{"connections": 1, "segments": 128000, "payload": 512, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"dimension": "tamanho da captura em segmentos de um fluxo", "level": 128000}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** execução concluída; o expoente é estimado na análise, sobre os cinco níveis
- **Aceitação:** run.completed == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second, memory.growth_bytes_per_unit
- **Timeout:** 900 s; **exige:** nada além do Python

### SCA-005 — tamanho da captura em segmentos de um fluxo: nível 256000

- **Objetivo:** medir como tempo e memória respondem a: tamanho da captura em segmentos de um fluxo
- **Hipótese:** crescimento no máximo linear na dimensão variada
- **Método:** `analyze.capture` sobre `tcp_bulk`
- **Entrada:** `{"connections": 1, "segments": 256000, "payload": 512, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"dimension": "tamanho da captura em segmentos de um fluxo", "level": 256000}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** execução concluída; o expoente é estimado na análise, sobre os cinco níveis
- **Aceitação:** run.completed == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second, memory.growth_bytes_per_unit
- **Timeout:** 900 s; **exige:** nada além do Python

### SCA-006 — contagem de pacotes no pipeline contínuo: nível 2000

- **Objetivo:** medir como tempo e memória respondem a: contagem de pacotes no pipeline contínuo
- **Hipótese:** crescimento no máximo linear na dimensão variada
- **Método:** `pipeline.replay` sobre `mixed_traffic`
- **Entrada:** `{"packets": 2000, "tcp_pct": 50, "udp_pct": 35, "arp_pct": 5, "vlan_pct": 10}`
- **Variáveis:** independentes `{"dimension": "contagem de pacotes no pipeline contínuo", "level": 2000}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** execução concluída; o expoente é estimado na análise, sobre os cinco níveis
- **Aceitação:** run.completed == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second, memory.growth_bytes_per_unit
- **Timeout:** 900 s; **exige:** nada além do Python

### SCA-007 — contagem de pacotes no pipeline contínuo: nível 8000

- **Objetivo:** medir como tempo e memória respondem a: contagem de pacotes no pipeline contínuo
- **Hipótese:** crescimento no máximo linear na dimensão variada
- **Método:** `pipeline.replay` sobre `mixed_traffic`
- **Entrada:** `{"packets": 8000, "tcp_pct": 50, "udp_pct": 35, "arp_pct": 5, "vlan_pct": 10}`
- **Variáveis:** independentes `{"dimension": "contagem de pacotes no pipeline contínuo", "level": 8000}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** execução concluída; o expoente é estimado na análise, sobre os cinco níveis
- **Aceitação:** run.completed == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second, memory.growth_bytes_per_unit
- **Timeout:** 900 s; **exige:** nada além do Python

### SCA-008 — contagem de pacotes no pipeline contínuo: nível 32000

- **Objetivo:** medir como tempo e memória respondem a: contagem de pacotes no pipeline contínuo
- **Hipótese:** crescimento no máximo linear na dimensão variada
- **Método:** `pipeline.replay` sobre `mixed_traffic`
- **Entrada:** `{"packets": 32000, "tcp_pct": 50, "udp_pct": 35, "arp_pct": 5, "vlan_pct": 10}`
- **Variáveis:** independentes `{"dimension": "contagem de pacotes no pipeline contínuo", "level": 32000}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** execução concluída; o expoente é estimado na análise, sobre os cinco níveis
- **Aceitação:** run.completed == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second, memory.growth_bytes_per_unit
- **Timeout:** 900 s; **exige:** nada além do Python

### SCA-009 — contagem de pacotes no pipeline contínuo: nível 128000

- **Objetivo:** medir como tempo e memória respondem a: contagem de pacotes no pipeline contínuo
- **Hipótese:** crescimento no máximo linear na dimensão variada
- **Método:** `pipeline.replay` sobre `mixed_traffic`
- **Entrada:** `{"packets": 128000, "tcp_pct": 50, "udp_pct": 35, "arp_pct": 5, "vlan_pct": 10}`
- **Variáveis:** independentes `{"dimension": "contagem de pacotes no pipeline contínuo", "level": 128000}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** execução concluída; o expoente é estimado na análise, sobre os cinco níveis
- **Aceitação:** run.completed == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second, memory.growth_bytes_per_unit
- **Timeout:** 900 s; **exige:** nada além do Python

### SCA-010 — contagem de pacotes no pipeline contínuo: nível 256000

- **Objetivo:** medir como tempo e memória respondem a: contagem de pacotes no pipeline contínuo
- **Hipótese:** crescimento no máximo linear na dimensão variada
- **Método:** `pipeline.replay` sobre `mixed_traffic`
- **Entrada:** `{"packets": 256000, "tcp_pct": 50, "udp_pct": 35, "arp_pct": 5, "vlan_pct": 10}`
- **Variáveis:** independentes `{"dimension": "contagem de pacotes no pipeline contínuo", "level": 256000}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** execução concluída; o expoente é estimado na análise, sobre os cinco níveis
- **Aceitação:** run.completed == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second, memory.growth_bytes_per_unit
- **Timeout:** 900 s; **exige:** nada além do Python

### SCA-011 — número de fluxos: nível 100

- **Objetivo:** medir como tempo e memória respondem a: número de fluxos
- **Hipótese:** crescimento no máximo linear na dimensão variada
- **Método:** `analyze.capture` sobre `tcp_bulk`
- **Entrada:** `{"connections": 100, "segments": 2, "payload": 512, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"dimension": "número de fluxos", "level": 100}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** execução concluída; o expoente é estimado na análise, sobre os cinco níveis
- **Aceitação:** run.completed == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second, memory.growth_bytes_per_unit
- **Timeout:** 900 s; **exige:** nada além do Python

### SCA-012 — número de fluxos: nível 400

- **Objetivo:** medir como tempo e memória respondem a: número de fluxos
- **Hipótese:** crescimento no máximo linear na dimensão variada
- **Método:** `analyze.capture` sobre `tcp_bulk`
- **Entrada:** `{"connections": 400, "segments": 2, "payload": 512, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"dimension": "número de fluxos", "level": 400}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** execução concluída; o expoente é estimado na análise, sobre os cinco níveis
- **Aceitação:** run.completed == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second, memory.growth_bytes_per_unit
- **Timeout:** 900 s; **exige:** nada além do Python

### SCA-013 — número de fluxos: nível 1600

- **Objetivo:** medir como tempo e memória respondem a: número de fluxos
- **Hipótese:** crescimento no máximo linear na dimensão variada
- **Método:** `analyze.capture` sobre `tcp_bulk`
- **Entrada:** `{"connections": 1600, "segments": 2, "payload": 512, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"dimension": "número de fluxos", "level": 1600}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** execução concluída; o expoente é estimado na análise, sobre os cinco níveis
- **Aceitação:** run.completed == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second, memory.growth_bytes_per_unit
- **Timeout:** 900 s; **exige:** nada além do Python

### SCA-014 — número de fluxos: nível 6400

- **Objetivo:** medir como tempo e memória respondem a: número de fluxos
- **Hipótese:** crescimento no máximo linear na dimensão variada
- **Método:** `analyze.capture` sobre `tcp_bulk`
- **Entrada:** `{"connections": 6400, "segments": 2, "payload": 512, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"dimension": "número de fluxos", "level": 6400}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** execução concluída; o expoente é estimado na análise, sobre os cinco níveis
- **Aceitação:** run.completed == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second, memory.growth_bytes_per_unit
- **Timeout:** 900 s; **exige:** nada além do Python

### SCA-015 — número de fluxos: nível 25600

- **Objetivo:** medir como tempo e memória respondem a: número de fluxos
- **Hipótese:** crescimento no máximo linear na dimensão variada
- **Método:** `analyze.capture` sobre `tcp_bulk`
- **Entrada:** `{"connections": 25600, "segments": 2, "payload": 512, "ip_version": 4, "format": "pcap"}`
- **Variáveis:** independentes `{"dimension": "número de fluxos", "level": 25600}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** execução concluída; o expoente é estimado na análise, sobre os cinco níveis
- **Aceitação:** run.completed == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second, memory.growth_bytes_per_unit
- **Timeout:** 900 s; **exige:** nada além do Python

### SCA-016 — número de hosts: nível 100

- **Objetivo:** medir como tempo e memória respondem a: número de hosts
- **Hipótese:** crescimento no máximo linear na dimensão variada
- **Método:** `analyze.capture` sobre `many_hosts`
- **Entrada:** `{"hosts": 100, "flows_per_host": 2}`
- **Variáveis:** independentes `{"dimension": "número de hosts", "level": 100}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** execução concluída; o expoente é estimado na análise, sobre os cinco níveis
- **Aceitação:** run.completed == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second, memory.growth_bytes_per_unit
- **Timeout:** 900 s; **exige:** nada além do Python

### SCA-017 — número de hosts: nível 400

- **Objetivo:** medir como tempo e memória respondem a: número de hosts
- **Hipótese:** crescimento no máximo linear na dimensão variada
- **Método:** `analyze.capture` sobre `many_hosts`
- **Entrada:** `{"hosts": 400, "flows_per_host": 2}`
- **Variáveis:** independentes `{"dimension": "número de hosts", "level": 400}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** execução concluída; o expoente é estimado na análise, sobre os cinco níveis
- **Aceitação:** run.completed == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second, memory.growth_bytes_per_unit
- **Timeout:** 900 s; **exige:** nada além do Python

### SCA-018 — número de hosts: nível 1600

- **Objetivo:** medir como tempo e memória respondem a: número de hosts
- **Hipótese:** crescimento no máximo linear na dimensão variada
- **Método:** `analyze.capture` sobre `many_hosts`
- **Entrada:** `{"hosts": 1600, "flows_per_host": 2}`
- **Variáveis:** independentes `{"dimension": "número de hosts", "level": 1600}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** execução concluída; o expoente é estimado na análise, sobre os cinco níveis
- **Aceitação:** run.completed == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second, memory.growth_bytes_per_unit
- **Timeout:** 900 s; **exige:** nada além do Python

### SCA-019 — número de hosts: nível 6400

- **Objetivo:** medir como tempo e memória respondem a: número de hosts
- **Hipótese:** crescimento no máximo linear na dimensão variada
- **Método:** `analyze.capture` sobre `many_hosts`
- **Entrada:** `{"hosts": 6400, "flows_per_host": 2}`
- **Variáveis:** independentes `{"dimension": "número de hosts", "level": 6400}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** execução concluída; o expoente é estimado na análise, sobre os cinco níveis
- **Aceitação:** run.completed == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second, memory.growth_bytes_per_unit
- **Timeout:** 900 s; **exige:** nada além do Python

### SCA-020 — número de hosts: nível 25600

- **Objetivo:** medir como tempo e memória respondem a: número de hosts
- **Hipótese:** crescimento no máximo linear na dimensão variada
- **Método:** `analyze.capture` sobre `many_hosts`
- **Entrada:** `{"hosts": 25600, "flows_per_host": 2}`
- **Variáveis:** independentes `{"dimension": "número de hosts", "level": 25600}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** execução concluída; o expoente é estimado na análise, sobre os cinco níveis
- **Aceitação:** run.completed == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second, memory.growth_bytes_per_unit
- **Timeout:** 900 s; **exige:** nada além do Python

### SCA-021 — número de transações: nível 500

- **Objetivo:** medir como tempo e memória respondem a: número de transações
- **Hipótese:** crescimento no máximo linear na dimensão variada
- **Método:** `analyze.capture` sobre `dns_exchanges`
- **Entrada:** `{"transactions": 500, "answers": 1, "transport": "udp"}`
- **Variáveis:** independentes `{"dimension": "número de transações", "level": 500}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** execução concluída; o expoente é estimado na análise, sobre os cinco níveis
- **Aceitação:** run.completed == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second, memory.growth_bytes_per_unit
- **Timeout:** 900 s; **exige:** nada além do Python

### SCA-022 — número de transações: nível 2000

- **Objetivo:** medir como tempo e memória respondem a: número de transações
- **Hipótese:** crescimento no máximo linear na dimensão variada
- **Método:** `analyze.capture` sobre `dns_exchanges`
- **Entrada:** `{"transactions": 2000, "answers": 1, "transport": "udp"}`
- **Variáveis:** independentes `{"dimension": "número de transações", "level": 2000}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** execução concluída; o expoente é estimado na análise, sobre os cinco níveis
- **Aceitação:** run.completed == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second, memory.growth_bytes_per_unit
- **Timeout:** 900 s; **exige:** nada além do Python

### SCA-023 — número de transações: nível 8000

- **Objetivo:** medir como tempo e memória respondem a: número de transações
- **Hipótese:** crescimento no máximo linear na dimensão variada
- **Método:** `analyze.capture` sobre `dns_exchanges`
- **Entrada:** `{"transactions": 8000, "answers": 1, "transport": "udp"}`
- **Variáveis:** independentes `{"dimension": "número de transações", "level": 8000}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** execução concluída; o expoente é estimado na análise, sobre os cinco níveis
- **Aceitação:** run.completed == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second, memory.growth_bytes_per_unit
- **Timeout:** 900 s; **exige:** nada além do Python

### SCA-024 — número de transações: nível 32000

- **Objetivo:** medir como tempo e memória respondem a: número de transações
- **Hipótese:** crescimento no máximo linear na dimensão variada
- **Método:** `analyze.capture` sobre `dns_exchanges`
- **Entrada:** `{"transactions": 32000, "answers": 1, "transport": "udp"}`
- **Variáveis:** independentes `{"dimension": "número de transações", "level": 32000}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** execução concluída; o expoente é estimado na análise, sobre os cinco níveis
- **Aceitação:** run.completed == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second, memory.growth_bytes_per_unit
- **Timeout:** 900 s; **exige:** nada além do Python

### SCA-025 — número de transações: nível 128000

- **Objetivo:** medir como tempo e memória respondem a: número de transações
- **Hipótese:** crescimento no máximo linear na dimensão variada
- **Método:** `analyze.capture` sobre `dns_exchanges`
- **Entrada:** `{"transactions": 128000, "answers": 1, "transport": "udp"}`
- **Variáveis:** independentes `{"dimension": "número de transações", "level": 128000}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** execução concluída; o expoente é estimado na análise, sobre os cinco níveis
- **Aceitação:** run.completed == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second, memory.growth_bytes_per_unit
- **Timeout:** 900 s; **exige:** nada além do Python

### SCA-026 — diversidade de protocolos: nível 1

- **Objetivo:** medir como tempo e memória respondem a: diversidade de protocolos
- **Hipótese:** crescimento no máximo linear na dimensão variada
- **Método:** `analyze.capture` sobre `protocol_diversity`
- **Entrada:** `{"protocols": 1, "packets": 32000}`
- **Variáveis:** independentes `{"dimension": "diversidade de protocolos", "level": 1}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** execução concluída; o expoente é estimado na análise, sobre os cinco níveis
- **Aceitação:** run.completed == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second, memory.growth_bytes_per_unit
- **Timeout:** 900 s; **exige:** nada além do Python

### SCA-027 — diversidade de protocolos: nível 2

- **Objetivo:** medir como tempo e memória respondem a: diversidade de protocolos
- **Hipótese:** crescimento no máximo linear na dimensão variada
- **Método:** `analyze.capture` sobre `protocol_diversity`
- **Entrada:** `{"protocols": 2, "packets": 32000}`
- **Variáveis:** independentes `{"dimension": "diversidade de protocolos", "level": 2}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** execução concluída; o expoente é estimado na análise, sobre os cinco níveis
- **Aceitação:** run.completed == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second, memory.growth_bytes_per_unit
- **Timeout:** 900 s; **exige:** nada além do Python

### SCA-028 — diversidade de protocolos: nível 4

- **Objetivo:** medir como tempo e memória respondem a: diversidade de protocolos
- **Hipótese:** crescimento no máximo linear na dimensão variada
- **Método:** `analyze.capture` sobre `protocol_diversity`
- **Entrada:** `{"protocols": 4, "packets": 32000}`
- **Variáveis:** independentes `{"dimension": "diversidade de protocolos", "level": 4}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** execução concluída; o expoente é estimado na análise, sobre os cinco níveis
- **Aceitação:** run.completed == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second, memory.growth_bytes_per_unit
- **Timeout:** 900 s; **exige:** nada além do Python

### SCA-029 — diversidade de protocolos: nível 6

- **Objetivo:** medir como tempo e memória respondem a: diversidade de protocolos
- **Hipótese:** crescimento no máximo linear na dimensão variada
- **Método:** `analyze.capture` sobre `protocol_diversity`
- **Entrada:** `{"protocols": 6, "packets": 32000}`
- **Variáveis:** independentes `{"dimension": "diversidade de protocolos", "level": 6}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** execução concluída; o expoente é estimado na análise, sobre os cinco níveis
- **Aceitação:** run.completed == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second, memory.growth_bytes_per_unit
- **Timeout:** 900 s; **exige:** nada além do Python

### SCA-030 — diversidade de protocolos: nível 8

- **Objetivo:** medir como tempo e memória respondem a: diversidade de protocolos
- **Hipótese:** crescimento no máximo linear na dimensão variada
- **Método:** `analyze.capture` sobre `protocol_diversity`
- **Entrada:** `{"protocols": 8, "packets": 32000}`
- **Variáveis:** independentes `{"dimension": "diversidade de protocolos", "level": 8}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** execução concluída; o expoente é estimado na análise, sobre os cinco níveis
- **Aceitação:** run.completed == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second, memory.growth_bytes_per_unit
- **Timeout:** 900 s; **exige:** nada além do Python

### SCA-031 — eventos de diagnóstico: nível 0

- **Objetivo:** medir como tempo e memória respondem a: eventos de diagnóstico
- **Hipótese:** crescimento no máximo linear na dimensão variada
- **Método:** `analyze.capture` sobre `event_rich`
- **Entrada:** `{"connections": 5000, "event_pct": 0}`
- **Variáveis:** independentes `{"dimension": "eventos de diagnóstico", "level": 0}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** execução concluída; o expoente é estimado na análise, sobre os cinco níveis
- **Aceitação:** run.completed == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second, memory.growth_bytes_per_unit
- **Timeout:** 900 s; **exige:** nada além do Python

### SCA-032 — eventos de diagnóstico: nível 10

- **Objetivo:** medir como tempo e memória respondem a: eventos de diagnóstico
- **Hipótese:** crescimento no máximo linear na dimensão variada
- **Método:** `analyze.capture` sobre `event_rich`
- **Entrada:** `{"connections": 5000, "event_pct": 10}`
- **Variáveis:** independentes `{"dimension": "eventos de diagnóstico", "level": 10}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** execução concluída; o expoente é estimado na análise, sobre os cinco níveis
- **Aceitação:** run.completed == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second, memory.growth_bytes_per_unit
- **Timeout:** 900 s; **exige:** nada além do Python

### SCA-033 — eventos de diagnóstico: nível 25

- **Objetivo:** medir como tempo e memória respondem a: eventos de diagnóstico
- **Hipótese:** crescimento no máximo linear na dimensão variada
- **Método:** `analyze.capture` sobre `event_rich`
- **Entrada:** `{"connections": 5000, "event_pct": 25}`
- **Variáveis:** independentes `{"dimension": "eventos de diagnóstico", "level": 25}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** execução concluída; o expoente é estimado na análise, sobre os cinco níveis
- **Aceitação:** run.completed == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second, memory.growth_bytes_per_unit
- **Timeout:** 900 s; **exige:** nada além do Python

### SCA-034 — eventos de diagnóstico: nível 50

- **Objetivo:** medir como tempo e memória respondem a: eventos de diagnóstico
- **Hipótese:** crescimento no máximo linear na dimensão variada
- **Método:** `analyze.capture` sobre `event_rich`
- **Entrada:** `{"connections": 5000, "event_pct": 50}`
- **Variáveis:** independentes `{"dimension": "eventos de diagnóstico", "level": 50}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** execução concluída; o expoente é estimado na análise, sobre os cinco níveis
- **Aceitação:** run.completed == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second, memory.growth_bytes_per_unit
- **Timeout:** 900 s; **exige:** nada além do Python

### SCA-035 — eventos de diagnóstico: nível 100

- **Objetivo:** medir como tempo e memória respondem a: eventos de diagnóstico
- **Hipótese:** crescimento no máximo linear na dimensão variada
- **Método:** `analyze.capture` sobre `event_rich`
- **Entrada:** `{"connections": 5000, "event_pct": 100}`
- **Variáveis:** independentes `{"dimension": "eventos de diagnóstico", "level": 100}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** execução concluída; o expoente é estimado na análise, sobre os cinco níveis
- **Aceitação:** run.completed == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second, memory.growth_bytes_per_unit
- **Timeout:** 900 s; **exige:** nada além do Python

### SCA-036 — registros de pré-processamento: nível 1000

- **Objetivo:** medir como tempo e memória respondem a: registros de pré-processamento
- **Hipótese:** crescimento no máximo linear na dimensão variada
- **Método:** `pre.fit` sobre `pipeline_spec`
- **Entrada:** `{"records": 1000, "fields": 4, "chain": "log1p,robust"}`
- **Variáveis:** independentes `{"dimension": "registros de pré-processamento", "level": 1000}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** execução concluída; o expoente é estimado na análise, sobre os cinco níveis
- **Aceitação:** run.completed == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second, memory.growth_bytes_per_unit
- **Timeout:** 900 s; **exige:** nada além do Python

### SCA-037 — registros de pré-processamento: nível 8000

- **Objetivo:** medir como tempo e memória respondem a: registros de pré-processamento
- **Hipótese:** crescimento no máximo linear na dimensão variada
- **Método:** `pre.fit` sobre `pipeline_spec`
- **Entrada:** `{"records": 8000, "fields": 4, "chain": "log1p,robust"}`
- **Variáveis:** independentes `{"dimension": "registros de pré-processamento", "level": 8000}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** execução concluída; o expoente é estimado na análise, sobre os cinco níveis
- **Aceitação:** run.completed == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second, memory.growth_bytes_per_unit
- **Timeout:** 900 s; **exige:** nada além do Python

### SCA-038 — registros de pré-processamento: nível 64000

- **Objetivo:** medir como tempo e memória respondem a: registros de pré-processamento
- **Hipótese:** crescimento no máximo linear na dimensão variada
- **Método:** `pre.fit` sobre `pipeline_spec`
- **Entrada:** `{"records": 64000, "fields": 4, "chain": "log1p,robust"}`
- **Variáveis:** independentes `{"dimension": "registros de pré-processamento", "level": 64000}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** execução concluída; o expoente é estimado na análise, sobre os cinco níveis
- **Aceitação:** run.completed == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second, memory.growth_bytes_per_unit
- **Timeout:** 900 s; **exige:** nada além do Python

### SCA-039 — registros de pré-processamento: nível 256000

- **Objetivo:** medir como tempo e memória respondem a: registros de pré-processamento
- **Hipótese:** crescimento no máximo linear na dimensão variada
- **Método:** `pre.fit` sobre `pipeline_spec`
- **Entrada:** `{"records": 256000, "fields": 4, "chain": "log1p,robust"}`
- **Variáveis:** independentes `{"dimension": "registros de pré-processamento", "level": 256000}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** execução concluída; o expoente é estimado na análise, sobre os cinco níveis
- **Aceitação:** run.completed == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second, memory.growth_bytes_per_unit
- **Timeout:** 900 s; **exige:** nada além do Python

### SCA-040 — registros de pré-processamento: nível 1000000

- **Objetivo:** medir como tempo e memória respondem a: registros de pré-processamento
- **Hipótese:** crescimento no máximo linear na dimensão variada
- **Método:** `pre.fit` sobre `pipeline_spec`
- **Entrada:** `{"records": 1000000, "fields": 4, "chain": "log1p,robust"}`
- **Variáveis:** independentes `{"dimension": "registros de pré-processamento", "level": 1000000}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** execução concluída; o expoente é estimado na análise, sobre os cinco níveis
- **Aceitação:** run.completed == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second, memory.growth_bytes_per_unit
- **Timeout:** 900 s; **exige:** nada além do Python

### SCA-041 — complexidade do pipeline (campos): nível 1

- **Objetivo:** medir como tempo e memória respondem a: complexidade do pipeline (campos)
- **Hipótese:** crescimento no máximo linear na dimensão variada
- **Método:** `pre.transform` sobre `pipeline_spec`
- **Entrada:** `{"records": 5000, "fields": 1, "chain": "log1p,standard"}`
- **Variáveis:** independentes `{"dimension": "complexidade do pipeline (campos)", "level": 1}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** execução concluída; o expoente é estimado na análise, sobre os cinco níveis
- **Aceitação:** run.completed == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second, memory.growth_bytes_per_unit
- **Timeout:** 900 s; **exige:** nada além do Python

### SCA-042 — complexidade do pipeline (campos): nível 4

- **Objetivo:** medir como tempo e memória respondem a: complexidade do pipeline (campos)
- **Hipótese:** crescimento no máximo linear na dimensão variada
- **Método:** `pre.transform` sobre `pipeline_spec`
- **Entrada:** `{"records": 5000, "fields": 4, "chain": "log1p,standard"}`
- **Variáveis:** independentes `{"dimension": "complexidade do pipeline (campos)", "level": 4}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** execução concluída; o expoente é estimado na análise, sobre os cinco níveis
- **Aceitação:** run.completed == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second, memory.growth_bytes_per_unit
- **Timeout:** 900 s; **exige:** nada além do Python

### SCA-043 — complexidade do pipeline (campos): nível 16

- **Objetivo:** medir como tempo e memória respondem a: complexidade do pipeline (campos)
- **Hipótese:** crescimento no máximo linear na dimensão variada
- **Método:** `pre.transform` sobre `pipeline_spec`
- **Entrada:** `{"records": 5000, "fields": 16, "chain": "log1p,standard"}`
- **Variáveis:** independentes `{"dimension": "complexidade do pipeline (campos)", "level": 16}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** execução concluída; o expoente é estimado na análise, sobre os cinco níveis
- **Aceitação:** run.completed == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second, memory.growth_bytes_per_unit
- **Timeout:** 900 s; **exige:** nada além do Python

### SCA-044 — complexidade do pipeline (campos): nível 64

- **Objetivo:** medir como tempo e memória respondem a: complexidade do pipeline (campos)
- **Hipótese:** crescimento no máximo linear na dimensão variada
- **Método:** `pre.transform` sobre `pipeline_spec`
- **Entrada:** `{"records": 5000, "fields": 64, "chain": "log1p,standard"}`
- **Variáveis:** independentes `{"dimension": "complexidade do pipeline (campos)", "level": 64}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** execução concluída; o expoente é estimado na análise, sobre os cinco níveis
- **Aceitação:** run.completed == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second, memory.growth_bytes_per_unit
- **Timeout:** 900 s; **exige:** nada além do Python

### SCA-045 — complexidade do pipeline (campos): nível 256

- **Objetivo:** medir como tempo e memória respondem a: complexidade do pipeline (campos)
- **Hipótese:** crescimento no máximo linear na dimensão variada
- **Método:** `pre.transform` sobre `pipeline_spec`
- **Entrada:** `{"records": 5000, "fields": 256, "chain": "log1p,standard"}`
- **Variáveis:** independentes `{"dimension": "complexidade do pipeline (campos)", "level": 256}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** execução concluída; o expoente é estimado na análise, sobre os cinco níveis
- **Aceitação:** run.completed == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second, memory.growth_bytes_per_unit
- **Timeout:** 900 s; **exige:** nada além do Python

### SCA-046 — tamanho do conjunto de referência do robust: nível 1000

- **Objetivo:** medir como tempo e memória respondem a: tamanho do conjunto de referência do robust
- **Hipótese:** crescimento no máximo linear na dimensão variada
- **Método:** `pre.scaler` sobre `records`
- **Entrada:** `{"records": 1000, "distribution": "lognormal"}`
- **Variáveis:** independentes `{"dimension": "tamanho do conjunto de referência do robust", "level": 1000}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** execução concluída; o expoente é estimado na análise, sobre os cinco níveis
- **Aceitação:** run.completed == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second, memory.growth_bytes_per_unit
- **Timeout:** 900 s; **exige:** nada além do Python

### SCA-047 — tamanho do conjunto de referência do robust: nível 10000

- **Objetivo:** medir como tempo e memória respondem a: tamanho do conjunto de referência do robust
- **Hipótese:** crescimento no máximo linear na dimensão variada
- **Método:** `pre.scaler` sobre `records`
- **Entrada:** `{"records": 10000, "distribution": "lognormal"}`
- **Variáveis:** independentes `{"dimension": "tamanho do conjunto de referência do robust", "level": 10000}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** execução concluída; o expoente é estimado na análise, sobre os cinco níveis
- **Aceitação:** run.completed == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second, memory.growth_bytes_per_unit
- **Timeout:** 900 s; **exige:** nada além do Python

### SCA-048 — tamanho do conjunto de referência do robust: nível 100000

- **Objetivo:** medir como tempo e memória respondem a: tamanho do conjunto de referência do robust
- **Hipótese:** crescimento no máximo linear na dimensão variada
- **Método:** `pre.scaler` sobre `records`
- **Entrada:** `{"records": 100000, "distribution": "lognormal"}`
- **Variáveis:** independentes `{"dimension": "tamanho do conjunto de referência do robust", "level": 100000}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** execução concluída; o expoente é estimado na análise, sobre os cinco níveis
- **Aceitação:** run.completed == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second, memory.growth_bytes_per_unit
- **Timeout:** 900 s; **exige:** nada além do Python

### SCA-049 — tamanho do conjunto de referência do robust: nível 500000

- **Objetivo:** medir como tempo e memória respondem a: tamanho do conjunto de referência do robust
- **Hipótese:** crescimento no máximo linear na dimensão variada
- **Método:** `pre.scaler` sobre `records`
- **Entrada:** `{"records": 500000, "distribution": "lognormal"}`
- **Variáveis:** independentes `{"dimension": "tamanho do conjunto de referência do robust", "level": 500000}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** execução concluída; o expoente é estimado na análise, sobre os cinco níveis
- **Aceitação:** run.completed == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second, memory.growth_bytes_per_unit
- **Timeout:** 900 s; **exige:** nada além do Python

### SCA-050 — tamanho do conjunto de referência do robust: nível 1000000

- **Objetivo:** medir como tempo e memória respondem a: tamanho do conjunto de referência do robust
- **Hipótese:** crescimento no máximo linear na dimensão variada
- **Método:** `pre.scaler` sobre `records`
- **Entrada:** `{"records": 1000000, "distribution": "lognormal"}`
- **Variáveis:** independentes `{"dimension": "tamanho do conjunto de referência do robust", "level": 1000000}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** execução concluída; o expoente é estimado na análise, sobre os cinco níveis
- **Aceitação:** run.completed == true
- **Medidas:** time.wall_seconds, time.cpu_seconds, memory.rss_peak_bytes, throughput.records_per_second, memory.growth_bytes_per_unit
- **Timeout:** 900 s; **exige:** nada além do Python

## ROB — Robustez

### ROB-001 — PCAP: arquivo vazio

- **Objetivo:** verificar falha segura e classificada diante de entrada ou condição adversa
- **Método:** `pcap.read` sobre `broken_capture`
- **Entrada:** `{"fault": "empty_file", "format": "pcap"}`
- **Variáveis:** independentes `{"fault": "empty_file"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** PcapReadError
- **Aceitação:** error.class == "PcapReadError"
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes
- **Timeout:** 60 s; **exige:** nada além do Python

### ROB-002 — PCAP: cabeçalho global de 23 bytes

- **Objetivo:** verificar falha segura e classificada diante de entrada ou condição adversa
- **Método:** `pcap.read` sobre `broken_capture`
- **Entrada:** `{"fault": "short_global_header", "format": "pcap"}`
- **Variáveis:** independentes `{"fault": "short_global_header"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** PcapReadError
- **Aceitação:** error.class == "PcapReadError"
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes
- **Timeout:** 60 s; **exige:** nada além do Python

### ROB-003 — PCAP: magic inválido

- **Objetivo:** verificar falha segura e classificada diante de entrada ou condição adversa
- **Método:** `pcap.read` sobre `broken_capture`
- **Entrada:** `{"fault": "bad_magic", "format": "pcap"}`
- **Variáveis:** independentes `{"fault": "bad_magic"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** PcapReadError
- **Aceitação:** error.class == "PcapReadError"
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes
- **Timeout:** 60 s; **exige:** nada além do Python

### ROB-004 — PCAP: somente cabeçalho global

- **Objetivo:** verificar falha segura e classificada diante de entrada ou condição adversa
- **Método:** `pcap.read` sobre `broken_capture`
- **Entrada:** `{"fault": "header_only", "format": "pcap"}`
- **Variáveis:** independentes `{"fault": "header_only"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** pacotes íntegros preservados
- **Aceitação:** run.completed == true; output.packets == "fixture.valid_packets"; output.warnings == 0
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes
- **Timeout:** 60 s; **exige:** nada além do Python

### ROB-005 — PCAP: cabeçalho de registro cortado

- **Objetivo:** verificar falha segura e classificada diante de entrada ou condição adversa
- **Método:** `pcap.read` sobre `broken_capture`
- **Entrada:** `{"fault": "truncated_record_header", "format": "pcap"}`
- **Variáveis:** independentes `{"fault": "truncated_record_header"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** pacotes íntegros preservados com aviso
- **Aceitação:** run.completed == true; output.packets == "fixture.valid_packets"; output.warnings > 0
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes
- **Timeout:** 60 s; **exige:** nada além do Python

### ROB-006 — PCAP: dados do último registro cortados

- **Objetivo:** verificar falha segura e classificada diante de entrada ou condição adversa
- **Método:** `pcap.read` sobre `broken_capture`
- **Entrada:** `{"fault": "truncated_record_data", "format": "pcap"}`
- **Variáveis:** independentes `{"fault": "truncated_record_data"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** pacotes íntegros preservados com aviso
- **Aceitação:** run.completed == true; output.packets == "fixture.valid_packets"; output.warnings > 0
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes
- **Timeout:** 60 s; **exige:** nada além do Python

### ROB-007 — PCAP: incl_len acima de MAX_RECORD

- **Objetivo:** verificar falha segura e classificada diante de entrada ou condição adversa
- **Método:** `pcap.read` sobre `broken_capture`
- **Entrada:** `{"fault": "implausible_length", "format": "pcap"}`
- **Variáveis:** independentes `{"fault": "implausible_length"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** pacotes íntegros preservados com aviso
- **Aceitação:** run.completed == true; output.packets == "fixture.valid_packets"; output.warnings > 0
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes
- **Timeout:** 60 s; **exige:** nada além do Python

### ROB-008 — PCAP: incl_len maior que snaplen

- **Objetivo:** verificar falha segura e classificada diante de entrada ou condição adversa
- **Método:** `pcap.read` sobre `broken_capture`
- **Entrada:** `{"fault": "exceeds_snaplen", "format": "pcap"}`
- **Variáveis:** independentes `{"fault": "exceeds_snaplen"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** pacotes íntegros preservados com aviso
- **Aceitação:** run.completed == true; output.packets == "fixture.valid_packets"; output.warnings > 0
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes
- **Timeout:** 60 s; **exige:** nada além do Python

### ROB-009 — PCAP: incl_len maior que orig_len

- **Objetivo:** verificar falha segura e classificada diante de entrada ou condição adversa
- **Método:** `pcap.read` sobre `broken_capture`
- **Entrada:** `{"fault": "exceeds_original", "format": "pcap"}`
- **Variáveis:** independentes `{"fault": "exceeds_original"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** pacotes íntegros preservados com aviso
- **Aceitação:** run.completed == true; output.packets == "fixture.valid_packets"; output.warnings > 0
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes
- **Timeout:** 60 s; **exige:** nada além do Python

### ROB-010 — PCAPNG: arquivo vazio

- **Objetivo:** verificar falha segura e classificada diante de entrada ou condição adversa
- **Método:** `pcap.read` sobre `broken_capture`
- **Entrada:** `{"fault": "empty_file", "format": "pcapng"}`
- **Variáveis:** independentes `{"fault": "empty_file"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** PcapReadError
- **Aceitação:** error.class == "PcapReadError"
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes
- **Timeout:** 60 s; **exige:** nada além do Python

### ROB-011 — PCAPNG: somente SHB

- **Objetivo:** verificar falha segura e classificada diante de entrada ou condição adversa
- **Método:** `pcap.read` sobre `broken_capture`
- **Entrada:** `{"fault": "section_only", "format": "pcapng"}`
- **Variáveis:** independentes `{"fault": "section_only"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** pacotes íntegros preservados
- **Aceitação:** run.completed == true; output.packets == "fixture.valid_packets"; output.warnings == 0
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes
- **Timeout:** 60 s; **exige:** nada além do Python

### ROB-012 — PCAPNG: SHB menor que 28 bytes

- **Objetivo:** verificar falha segura e classificada diante de entrada ou condição adversa
- **Método:** `pcap.read` sobre `broken_capture`
- **Entrada:** `{"fault": "short_shb", "format": "pcapng"}`
- **Variáveis:** independentes `{"fault": "short_shb"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** PcapReadError
- **Aceitação:** error.class == "PcapReadError"
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes
- **Timeout:** 60 s; **exige:** nada além do Python

### ROB-013 — PCAPNG: byte-order magic inválido

- **Objetivo:** verificar falha segura e classificada diante de entrada ou condição adversa
- **Método:** `pcap.read` sobre `broken_capture`
- **Entrada:** `{"fault": "bad_byte_order", "format": "pcapng"}`
- **Variáveis:** independentes `{"fault": "bad_byte_order"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** PcapReadError
- **Aceitação:** error.class == "PcapReadError"
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes
- **Timeout:** 60 s; **exige:** nada além do Python

### ROB-014 — PCAPNG: tamanho de bloco não múltiplo de 4

- **Objetivo:** verificar falha segura e classificada diante de entrada ou condição adversa
- **Método:** `pcap.read` sobre `broken_capture`
- **Entrada:** `{"fault": "bad_block_length", "format": "pcapng"}`
- **Variáveis:** independentes `{"fault": "bad_block_length"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** PcapReadError
- **Aceitação:** error.class == "PcapReadError"
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes
- **Timeout:** 60 s; **exige:** nada além do Python

### ROB-015 — PCAPNG: último bloco cortado

- **Objetivo:** verificar falha segura e classificada diante de entrada ou condição adversa
- **Método:** `pcap.read` sobre `broken_capture`
- **Entrada:** `{"fault": "truncated_block", "format": "pcapng"}`
- **Variáveis:** independentes `{"fault": "truncated_block"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** pacotes íntegros preservados com aviso
- **Aceitação:** run.completed == true; output.packets == "fixture.valid_packets"; output.warnings > 0
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes
- **Timeout:** 60 s; **exige:** nada além do Python

### ROB-016 — PCAPNG: tamanho final inconsistente

- **Objetivo:** verificar falha segura e classificada diante de entrada ou condição adversa
- **Método:** `pcap.read` sobre `broken_capture`
- **Entrada:** `{"fault": "trailer_mismatch", "format": "pcapng"}`
- **Variáveis:** independentes `{"fault": "trailer_mismatch"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** pacotes íntegros preservados com aviso
- **Aceitação:** run.completed == true; output.packets == "fixture.valid_packets"; output.warnings > 0
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes
- **Timeout:** 60 s; **exige:** nada além do Python

### ROB-017 — PCAPNG: EPB de interface inexistente

- **Objetivo:** verificar falha segura e classificada diante de entrada ou condição adversa
- **Método:** `pcap.read` sobre `broken_capture`
- **Entrada:** `{"fault": "unknown_interface", "format": "pcapng"}`
- **Variáveis:** independentes `{"fault": "unknown_interface"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** pacotes íntegros preservados com aviso
- **Aceitação:** run.completed == true; output.packets == "fixture.valid_packets"; output.warnings > 0
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes
- **Timeout:** 60 s; **exige:** nada além do Python

### ROB-018 — PCAPNG: captured_len maior que o bloco

- **Objetivo:** verificar falha segura e classificada diante de entrada ou condição adversa
- **Método:** `pcap.read` sobre `broken_capture`
- **Entrada:** `{"fault": "epb_overflow", "format": "pcapng"}`
- **Variáveis:** independentes `{"fault": "epb_overflow"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** pacotes íntegros preservados com aviso
- **Aceitação:** run.completed == true; output.packets == "fixture.valid_packets"; output.warnings > 0
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes
- **Timeout:** 60 s; **exige:** nada além do Python

### ROB-019 — PCAPNG: IDB incompleto

- **Objetivo:** verificar falha segura e classificada diante de entrada ou condição adversa
- **Método:** `pcap.read` sobre `broken_capture`
- **Entrada:** `{"fault": "short_idb", "format": "pcapng"}`
- **Variáveis:** independentes `{"fault": "short_idb"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** pacotes íntegros preservados com aviso
- **Aceitação:** run.completed == true; output.packets == "fixture.valid_packets"; output.warnings > 0
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes
- **Timeout:** 60 s; **exige:** nada além do Python

### ROB-020 — PCAPNG: bloco de tipo desconhecido

- **Objetivo:** verificar falha segura e classificada diante de entrada ou condição adversa
- **Método:** `pcap.read` sobre `broken_capture`
- **Entrada:** `{"fault": "unknown_block", "format": "pcapng"}`
- **Variáveis:** independentes `{"fault": "unknown_block"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** pacotes íntegros preservados
- **Aceitação:** run.completed == true; output.packets == "fixture.valid_packets"; output.warnings == 0
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes
- **Timeout:** 60 s; **exige:** nada além do Python

### ROB-021 — quadro adverso: linktype não suportado

- **Objetivo:** verificar falha segura e classificada diante de entrada ou condição adversa
- **Método:** `analyze.capture` sobre `broken_packet`
- **Entrada:** `{"fault": "unsupported_linktype"}`
- **Variáveis:** independentes `{"fault": "unsupported_linktype"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** análise concluída; os demais pacotes são preservados
- **Aceitação:** run.completed == true; output.packets == "fixture.packets"
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes
- **Timeout:** 60 s; **exige:** nada além do Python

### ROB-022 — quadro adverso: quadro Ethernet de 10 bytes

- **Objetivo:** verificar falha segura e classificada diante de entrada ou condição adversa
- **Método:** `analyze.capture` sobre `broken_packet`
- **Entrada:** `{"fault": "short_ethernet"}`
- **Variáveis:** independentes `{"fault": "short_ethernet"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** análise concluída; os demais pacotes são preservados
- **Aceitação:** run.completed == true; output.packets == "fixture.packets"
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes
- **Timeout:** 60 s; **exige:** nada além do Python

### ROB-023 — quadro adverso: cabeçalho IPv4 cortado

- **Objetivo:** verificar falha segura e classificada diante de entrada ou condição adversa
- **Método:** `analyze.capture` sobre `broken_packet`
- **Entrada:** `{"fault": "ipv4_short"}`
- **Variáveis:** independentes `{"fault": "ipv4_short"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** análise concluída; os demais pacotes são preservados
- **Aceitação:** run.completed == true; output.packets == "fixture.packets"; output.malformed > 0
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes
- **Timeout:** 60 s; **exige:** nada além do Python

### ROB-024 — quadro adverso: IPv4 com IHL menor que 5

- **Objetivo:** verificar falha segura e classificada diante de entrada ou condição adversa
- **Método:** `analyze.capture` sobre `broken_packet`
- **Entrada:** `{"fault": "ipv4_bad_ihl"}`
- **Variáveis:** independentes `{"fault": "ipv4_bad_ihl"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** análise concluída; os demais pacotes são preservados
- **Aceitação:** run.completed == true; output.packets == "fixture.packets"; output.malformed > 0
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes
- **Timeout:** 60 s; **exige:** nada além do Python

### ROB-025 — quadro adverso: IPv4 com versão errada

- **Objetivo:** verificar falha segura e classificada diante de entrada ou condição adversa
- **Método:** `analyze.capture` sobre `broken_packet`
- **Entrada:** `{"fault": "ipv4_bad_version"}`
- **Variáveis:** independentes `{"fault": "ipv4_bad_version"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** análise concluída; os demais pacotes são preservados
- **Aceitação:** run.completed == true; output.packets == "fixture.packets"; output.malformed > 0
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes
- **Timeout:** 60 s; **exige:** nada além do Python

### ROB-026 — quadro adverso: cabeçalho IPv6 cortado

- **Objetivo:** verificar falha segura e classificada diante de entrada ou condição adversa
- **Método:** `analyze.capture` sobre `broken_packet`
- **Entrada:** `{"fault": "ipv6_short"}`
- **Variáveis:** independentes `{"fault": "ipv6_short"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** análise concluída; os demais pacotes são preservados
- **Aceitação:** run.completed == true; output.packets == "fixture.packets"; output.malformed > 0
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes
- **Timeout:** 60 s; **exige:** nada além do Python

### ROB-027 — quadro adverso: cadeia de extensão IPv6 cortada

- **Objetivo:** verificar falha segura e classificada diante de entrada ou condição adversa
- **Método:** `analyze.capture` sobre `broken_packet`
- **Entrada:** `{"fault": "ipv6_bad_extension"}`
- **Variáveis:** independentes `{"fault": "ipv6_bad_extension"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** análise concluída; os demais pacotes são preservados
- **Aceitação:** run.completed == true; output.packets == "fixture.packets"; output.malformed > 0
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes
- **Timeout:** 60 s; **exige:** nada além do Python

### ROB-028 — quadro adverso: segmento TCP menor que 20 bytes

- **Objetivo:** verificar falha segura e classificada diante de entrada ou condição adversa
- **Método:** `analyze.capture` sobre `broken_packet`
- **Entrada:** `{"fault": "tcp_short"}`
- **Variáveis:** independentes `{"fault": "tcp_short"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** análise concluída; os demais pacotes são preservados
- **Aceitação:** run.completed == true; output.packets == "fixture.packets"; output.malformed > 0
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes
- **Timeout:** 60 s; **exige:** nada além do Python

### ROB-029 — quadro adverso: data offset TCP inválido

- **Objetivo:** verificar falha segura e classificada diante de entrada ou condição adversa
- **Método:** `analyze.capture` sobre `broken_packet`
- **Entrada:** `{"fault": "tcp_bad_offset"}`
- **Variáveis:** independentes `{"fault": "tcp_bad_offset"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** análise concluída; os demais pacotes são preservados
- **Aceitação:** run.completed == true; output.packets == "fixture.packets"; output.malformed > 0
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes
- **Timeout:** 60 s; **exige:** nada além do Python

### ROB-030 — quadro adverso: comprimento UDP impossível

- **Objetivo:** verificar falha segura e classificada diante de entrada ou condição adversa
- **Método:** `analyze.capture` sobre `broken_packet`
- **Entrada:** `{"fault": "udp_bad_length"}`
- **Variáveis:** independentes `{"fault": "udp_bad_length"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** análise concluída; os demais pacotes são preservados
- **Aceitação:** run.completed == true; output.packets == "fixture.packets"
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes
- **Timeout:** 60 s; **exige:** nada além do Python

### ROB-031 — quadro adverso: DNS com laço de compressão

- **Objetivo:** verificar falha segura e classificada diante de entrada ou condição adversa
- **Método:** `analyze.capture` sobre `broken_packet`
- **Entrada:** `{"fault": "dns_compression_loop"}`
- **Variáveis:** independentes `{"fault": "dns_compression_loop"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** análise concluída; os demais pacotes são preservados
- **Aceitação:** run.completed == true; output.packets == "fixture.packets"
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes
- **Timeout:** 60 s; **exige:** nada além do Python

### ROB-032 — quadro adverso: HTTP com Content-Length contraditório

- **Objetivo:** verificar falha segura e classificada diante de entrada ou condição adversa
- **Método:** `analyze.capture` sobre `broken_packet`
- **Entrada:** `{"fault": "http_conflicting_length"}`
- **Variáveis:** independentes `{"fault": "http_conflicting_length"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** análise concluída; os demais pacotes são preservados
- **Aceitação:** run.completed == true; output.packets == "fixture.packets"
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes
- **Timeout:** 60 s; **exige:** nada além do Python

### ROB-033 — quadro adverso: ClientHello TLS incompleto

- **Objetivo:** verificar falha segura e classificada diante de entrada ou condição adversa
- **Método:** `analyze.capture` sobre `broken_packet`
- **Entrada:** `{"fault": "tls_truncated_hello"}`
- **Variáveis:** independentes `{"fault": "tls_truncated_hello"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** análise concluída; os demais pacotes são preservados
- **Aceitação:** run.completed == true; output.packets == "fixture.packets"
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes
- **Timeout:** 60 s; **exige:** nada além do Python

### ROB-034 — configuração com JSON inválido

- **Objetivo:** verificar falha segura e classificada diante de entrada ou condição adversa
- **Método:** `config.parse` sobre `environment_fault`
- **Entrada:** `{"fault": "invalid_json_config"}`
- **Variáveis:** independentes `{"fault": "invalid_json_config"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** configuração com JSON inválido: falha segura
- **Aceitação:** error.class == "ConfigError"
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes
- **Timeout:** 60 s; **exige:** nada além do Python

### ROB-035 — limiar NaN na configuração

- **Objetivo:** verificar falha segura e classificada diante de entrada ou condição adversa
- **Método:** `config.parse` sobre `environment_fault`
- **Entrada:** `{"fault": "nan_threshold"}`
- **Variáveis:** independentes `{"fault": "nan_threshold"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** limiar NaN na configuração: falha segura
- **Aceitação:** error.class == "ConfigError"
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes
- **Timeout:** 60 s; **exige:** nada além do Python

### ROB-036 — limiar negativo

- **Objetivo:** verificar falha segura e classificada diante de entrada ou condição adversa
- **Método:** `config.parse` sobre `environment_fault`
- **Entrada:** `{"fault": "negative_threshold"}`
- **Variáveis:** independentes `{"fault": "negative_threshold"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** limiar negativo: falha segura
- **Aceitação:** error.class == "ConfigError"
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes
- **Timeout:** 60 s; **exige:** nada além do Python

### ROB-037 — queue_packets igual a zero

- **Objetivo:** verificar falha segura e classificada diante de entrada ou condição adversa
- **Método:** `config.parse` sobre `environment_fault`
- **Entrada:** `{"fault": "zero_queue"}`
- **Variáveis:** independentes `{"fault": "zero_queue"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** queue_packets igual a zero: falha segura
- **Aceitação:** error.class == "ConfigError"
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes
- **Timeout:** 60 s; **exige:** nada além do Python

### ROB-038 — arquivo de configuração inexistente

- **Objetivo:** verificar falha segura e classificada diante de entrada ou condição adversa
- **Método:** `config.parse` sobre `environment_fault`
- **Entrada:** `{"fault": "missing_config_file"}`
- **Variáveis:** independentes `{"fault": "missing_config_file"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** arquivo de configuração inexistente: falha segura
- **Aceitação:** error.class == "ConfigError"
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes
- **Timeout:** 60 s; **exige:** nada além do Python

### ROB-039 — linha JSONL acima de 1 MiB

- **Objetivo:** verificar falha segura e classificada diante de entrada ou condição adversa
- **Método:** `pre.records` sobre `environment_fault`
- **Entrada:** `{"fault": "huge_jsonl_line"}`
- **Variáveis:** independentes `{"fault": "huge_jsonl_line"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** linha JSONL acima de 1 MiB: falha segura
- **Aceitação:** error.class == "PreprocessingError"
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes
- **Timeout:** 60 s; **exige:** nada além do Python

### ROB-040 — chave repetida em JSONL

- **Objetivo:** verificar falha segura e classificada diante de entrada ou condição adversa
- **Método:** `pre.records` sobre `environment_fault`
- **Entrada:** `{"fault": "duplicate_json_keys"}`
- **Variáveis:** independentes `{"fault": "duplicate_json_keys"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** chave repetida em JSONL: falha segura
- **Aceitação:** error.class == "PreprocessingError"
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes
- **Timeout:** 60 s; **exige:** nada além do Python

### ROB-041 — JSON com aninhamento extremo

- **Objetivo:** verificar falha segura e classificada diante de entrada ou condição adversa
- **Método:** `pre.records` sobre `environment_fault`
- **Entrada:** `{"fault": "deeply_nested_json"}`
- **Variáveis:** independentes `{"fault": "deeply_nested_json"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** JSON com aninhamento extremo: falha segura
- **Aceitação:** error.class == "PreprocessingError"
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes
- **Timeout:** 60 s; **exige:** nada além do Python

### ROB-042 — célula iniciada por fórmula é neutralizada

- **Objetivo:** verificar falha segura e classificada diante de entrada ou condição adversa
- **Método:** `csv.render` sobre `environment_fault`
- **Entrada:** `{"fault": "csv_formula_injection"}`
- **Variáveis:** independentes `{"fault": "csv_formula_injection"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** célula iniciada por fórmula é neutralizada: falha segura
- **Aceitação:** run.completed == true; output.matches_expected == true
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes
- **Timeout:** 60 s; **exige:** nada além do Python

### ROB-043 — 100 mil quadros malformados repetidos

- **Objetivo:** verificar falha segura e classificada diante de entrada ou condição adversa
- **Método:** `analyze.capture` sobre `environment_fault`
- **Entrada:** `{"fault": "repeated_malformed"}`
- **Variáveis:** independentes `{"fault": "repeated_malformed"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** 100 mil quadros malformados repetidos: falha segura
- **Aceitação:** run.completed == true
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes
- **Timeout:** 60 s; **exige:** nada além do Python

### ROB-044 — excesso de avisos fica limitado

- **Objetivo:** verificar falha segura e classificada diante de entrada ou condição adversa
- **Método:** `pcap.read` sobre `environment_fault`
- **Entrada:** `{"fault": "warning_flood"}`
- **Variáveis:** independentes `{"fault": "warning_flood"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** excesso de avisos fica limitado: falha segura
- **Aceitação:** run.completed == true; output.warnings <= 201
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes
- **Timeout:** 60 s; **exige:** nada além do Python

### ROB-045 — excesso de fluxos provoca descarte contado

- **Objetivo:** verificar falha segura e classificada diante de entrada ou condição adversa
- **Método:** `pipeline.replay` sobre `environment_fault`
- **Entrada:** `{"fault": "max_flows_overflow"}`
- **Variáveis:** independentes `{"fault": "max_flows_overflow"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** excesso de fluxos provoca descarte contado: falha segura
- **Aceitação:** run.completed == true; live.evicted_flows > 0
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes
- **Timeout:** 60 s; **exige:** nada além do Python

### ROB-046 — interrupção por stop() analisa o que já foi capturado

- **Objetivo:** verificar falha segura e classificada diante de entrada ou condição adversa
- **Método:** `pipeline.replay` sobre `environment_fault`
- **Entrada:** `{"fault": "stop_midway"}`
- **Variáveis:** independentes `{"fault": "stop_midway"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** interrupção por stop() analisa o que já foi capturado: falha segura
- **Aceitação:** run.completed == true; live.end_reason == "stopped"; live.unaccounted == 0; data.leaked_threads == 0
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes
- **Timeout:** 60 s; **exige:** nada além do Python

### ROB-047 — origem que levanta exceção no meio

- **Objetivo:** verificar falha segura e classificada diante de entrada ou condição adversa
- **Método:** `pipeline.replay` sobre `environment_fault`
- **Entrada:** `{"fault": "source_raises_midway"}`
- **Variáveis:** independentes `{"fault": "source_raises_midway"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** origem que levanta exceção no meio: falha segura
- **Aceitação:** run.completed == true; live.end_reason == "error"; data.leaked_threads == 0
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes
- **Timeout:** 60 s; **exige:** nada além do Python

### ROB-048 — arquivo sem permissão de leitura

- **Objetivo:** verificar falha segura e classificada diante de entrada ou condição adversa
- **Método:** `pcap.read` sobre `environment_fault`
- **Entrada:** `{"fault": "unreadable_file"}`
- **Variáveis:** independentes `{"fault": "unreadable_file"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** arquivo sem permissão de leitura: falha segura
- **Aceitação:** error.class == "PermissionError"
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes
- **Timeout:** 60 s; **exige:** non_root

### ROB-049 — saída existente não é sobrescrita

- **Objetivo:** verificar falha segura e classificada diante de entrada ou condição adversa
- **Método:** `capture.write` sobre `environment_fault`
- **Entrada:** `{"fault": "existing_output"}`
- **Variáveis:** independentes `{"fault": "existing_output"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** saída existente não é sobrescrita: falha segura
- **Aceitação:** error.class == "FileExistsError"; data.preserved == true
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes
- **Timeout:** 60 s; **exige:** nada além do Python

### ROB-050 — erro de E/S ao gravar saída

- **Objetivo:** verificar falha segura e classificada diante de entrada ou condição adversa
- **Método:** `pipeline.replay` sobre `environment_fault`
- **Entrada:** `{"fault": "output_write_oserror"}`
- **Variáveis:** independentes `{"fault": "output_write_oserror"}`; controladas `{"seed": 20261231, "process": "novo por repetição"}`
- **Esperado:** erro de E/S ao gravar saída: falha segura
- **Aceitação:** error.class == "OSError"; data.leaked_threads == 0; data.preserved == true
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes
- **Timeout:** 60 s; **exige:** nada além do Python

## PRE — Pré-processamento

### PRE-001 — log1p contra referência, distribuição uniform

- **Objetivo:** verificar correção numérica e de contrato do pré-processamento
- **Método:** `pre.transform` sobre `pipeline_spec`
- **Entrada:** `{"records": 1000, "fields": 1, "chain": "log1p"}`
- **Variáveis:** independentes `{"condition": "log1p", "records": 1000}`; controladas `{"seed": 20261231, "reference_rtol": 1e-12, "roundtrip_rtol": 1e-09, "atol": 1e-12}`
- **Esperado:** concorda com NumPy/scikit-learn
- **Aceitação:** run.completed == true; output.matches_reference == true
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes, throughput.records_per_second
- **Timeout:** 120 s; **exige:** numpy, sklearn

### PRE-002 — log1p contra referência, distribuição lognormal

- **Objetivo:** verificar correção numérica e de contrato do pré-processamento
- **Método:** `pre.transform` sobre `pipeline_spec`
- **Entrada:** `{"records": 100000, "fields": 1, "chain": "log1p"}`
- **Variáveis:** independentes `{"condition": "log1p", "records": 100000}`; controladas `{"seed": 20261231, "reference_rtol": 1e-12, "roundtrip_rtol": 1e-09, "atol": 1e-12}`
- **Esperado:** concorda com NumPy/scikit-learn
- **Aceitação:** run.completed == true; output.matches_reference == true
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes, throughput.records_per_second
- **Timeout:** 120 s; **exige:** numpy, sklearn

### PRE-003 — standard contra referência, distribuição uniform

- **Objetivo:** verificar correção numérica e de contrato do pré-processamento
- **Método:** `pre.transform` sobre `pipeline_spec`
- **Entrada:** `{"records": 1000, "fields": 1, "chain": "standard"}`
- **Variáveis:** independentes `{"condition": "standard", "records": 1000}`; controladas `{"seed": 20261231, "reference_rtol": 1e-12, "roundtrip_rtol": 1e-09, "atol": 1e-12}`
- **Esperado:** concorda com NumPy/scikit-learn
- **Aceitação:** run.completed == true; output.matches_reference == true
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes, throughput.records_per_second
- **Timeout:** 120 s; **exige:** numpy, sklearn

### PRE-004 — standard contra referência, distribuição lognormal

- **Objetivo:** verificar correção numérica e de contrato do pré-processamento
- **Método:** `pre.transform` sobre `pipeline_spec`
- **Entrada:** `{"records": 100000, "fields": 1, "chain": "standard"}`
- **Variáveis:** independentes `{"condition": "standard", "records": 100000}`; controladas `{"seed": 20261231, "reference_rtol": 1e-12, "roundtrip_rtol": 1e-09, "atol": 1e-12}`
- **Esperado:** concorda com NumPy/scikit-learn
- **Aceitação:** run.completed == true; output.matches_reference == true
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes, throughput.records_per_second
- **Timeout:** 120 s; **exige:** numpy, sklearn

### PRE-005 — robust contra referência, distribuição uniform

- **Objetivo:** verificar correção numérica e de contrato do pré-processamento
- **Método:** `pre.transform` sobre `pipeline_spec`
- **Entrada:** `{"records": 1000, "fields": 1, "chain": "robust"}`
- **Variáveis:** independentes `{"condition": "robust", "records": 1000}`; controladas `{"seed": 20261231, "reference_rtol": 1e-12, "roundtrip_rtol": 1e-09, "atol": 1e-12}`
- **Esperado:** concorda com NumPy/scikit-learn
- **Aceitação:** run.completed == true; output.matches_reference == true
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes, throughput.records_per_second
- **Timeout:** 120 s; **exige:** numpy, sklearn

### PRE-006 — robust contra referência, distribuição lognormal

- **Objetivo:** verificar correção numérica e de contrato do pré-processamento
- **Método:** `pre.transform` sobre `pipeline_spec`
- **Entrada:** `{"records": 100000, "fields": 1, "chain": "robust"}`
- **Variáveis:** independentes `{"condition": "robust", "records": 100000}`; controladas `{"seed": 20261231, "reference_rtol": 1e-12, "roundtrip_rtol": 1e-09, "atol": 1e-12}`
- **Esperado:** concorda com NumPy/scikit-learn
- **Aceitação:** run.completed == true; output.matches_reference == true
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes, throughput.records_per_second
- **Timeout:** 120 s; **exige:** numpy, sklearn

### PRE-007 — minmax contra referência, distribuição uniform

- **Objetivo:** verificar correção numérica e de contrato do pré-processamento
- **Método:** `pre.transform` sobre `pipeline_spec`
- **Entrada:** `{"records": 1000, "fields": 1, "chain": "minmax"}`
- **Variáveis:** independentes `{"condition": "minmax", "records": 1000}`; controladas `{"seed": 20261231, "reference_rtol": 1e-12, "roundtrip_rtol": 1e-09, "atol": 1e-12}`
- **Esperado:** concorda com NumPy/scikit-learn
- **Aceitação:** run.completed == true; output.matches_reference == true
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes, throughput.records_per_second
- **Timeout:** 120 s; **exige:** numpy, sklearn

### PRE-008 — minmax contra referência, distribuição lognormal

- **Objetivo:** verificar correção numérica e de contrato do pré-processamento
- **Método:** `pre.transform` sobre `pipeline_spec`
- **Entrada:** `{"records": 100000, "fields": 1, "chain": "minmax"}`
- **Variáveis:** independentes `{"condition": "minmax", "records": 100000}`; controladas `{"seed": 20261231, "reference_rtol": 1e-12, "roundtrip_rtol": 1e-09, "atol": 1e-12}`
- **Esperado:** concorda com NumPy/scikit-learn
- **Aceitação:** run.completed == true; output.matches_reference == true
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes, throughput.records_per_second
- **Timeout:** 120 s; **exige:** numpy, sklearn

### PRE-009 — composição log1p→standard contra referência

- **Objetivo:** verificar correção numérica e de contrato do pré-processamento
- **Método:** `pre.transform` sobre `pipeline_spec`
- **Entrada:** `{"records": 10000, "fields": 2, "chain": "log1p,standard"}`
- **Variáveis:** independentes `{"condition": "log1p,standard", "records": 10000}`; controladas `{"seed": 20261231, "reference_rtol": 1e-12, "roundtrip_rtol": 1e-09, "atol": 1e-12}`
- **Esperado:** concorda com a referência
- **Aceitação:** run.completed == true; output.matches_reference == true
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes, throughput.records_per_second
- **Timeout:** 120 s; **exige:** numpy, sklearn

### PRE-010 — composição log1p→robust contra referência

- **Objetivo:** verificar correção numérica e de contrato do pré-processamento
- **Método:** `pre.transform` sobre `pipeline_spec`
- **Entrada:** `{"records": 10000, "fields": 2, "chain": "log1p,robust"}`
- **Variáveis:** independentes `{"condition": "log1p,robust", "records": 10000}`; controladas `{"seed": 20261231, "reference_rtol": 1e-12, "roundtrip_rtol": 1e-09, "atol": 1e-12}`
- **Esperado:** concorda com a referência
- **Aceitação:** run.completed == true; output.matches_reference == true
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes, throughput.records_per_second
- **Timeout:** 120 s; **exige:** numpy, sklearn

### PRE-011 — valores zero em log1p e scalers

- **Objetivo:** verificar correção numérica e de contrato do pré-processamento
- **Método:** `pre.scaler` sobre `values`
- **Entrada:** `{"case": "zeros"}`
- **Variáveis:** independentes `{"condition": "zeros"}`; controladas `{"seed": 20261231, "reference_rtol": 1e-12, "roundtrip_rtol": 1e-09, "atol": 1e-12}`
- **Esperado:** resultado calculado à mão
- **Aceitação:** run.completed == true; output.matches_expected == true
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes, throughput.records_per_second
- **Timeout:** 120 s; **exige:** nada além do Python

### PRE-012 — valores grandes (1e15)

- **Objetivo:** verificar correção numérica e de contrato do pré-processamento
- **Método:** `pre.scaler` sobre `values`
- **Entrada:** `{"case": "large_1e15"}`
- **Variáveis:** independentes `{"condition": "large_1e15"}`; controladas `{"seed": 20261231, "reference_rtol": 1e-12, "roundtrip_rtol": 1e-09, "atol": 1e-12}`
- **Esperado:** ida-e-volta dentro da tolerância
- **Aceitação:** run.completed == true; output.matches_expected == true
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes, throughput.records_per_second
- **Timeout:** 120 s; **exige:** nada além do Python

### PRE-013 — valores minúsculos (1e-12)

- **Objetivo:** verificar correção numérica e de contrato do pré-processamento
- **Método:** `pre.scaler` sobre `values`
- **Entrada:** `{"case": "tiny_1e-12"}`
- **Variáveis:** independentes `{"condition": "tiny_1e-12"}`; controladas `{"seed": 20261231, "reference_rtol": 1e-12, "roundtrip_rtol": 1e-09, "atol": 1e-12}`
- **Esperado:** log1p preserva precisão relativa
- **Aceitação:** run.completed == true; output.matches_expected == true
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes, throughput.records_per_second
- **Timeout:** 120 s; **exige:** nada além do Python

### PRE-014 — negativos em standard, robust e minmax

- **Objetivo:** verificar correção numérica e de contrato do pré-processamento
- **Método:** `pre.scaler` sobre `values`
- **Entrada:** `{"case": "negative_standard"}`
- **Variáveis:** independentes `{"condition": "negative_standard"}`; controladas `{"seed": 20261231, "reference_rtol": 1e-12, "roundtrip_rtol": 1e-09, "atol": 1e-12}`
- **Esperado:** resultado calculado à mão
- **Aceitação:** run.completed == true; output.matches_expected == true
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes, throughput.records_per_second
- **Timeout:** 120 s; **exige:** nada além do Python

### PRE-015 — negativo em log1p

- **Objetivo:** verificar correção numérica e de contrato do pré-processamento
- **Método:** `pre.scaler` sobre `values`
- **Entrada:** `{"case": "negative_log1p"}`
- **Variáveis:** independentes `{"condition": "negative_log1p"}`; controladas `{"seed": 20261231, "reference_rtol": 1e-12, "roundtrip_rtol": 1e-09, "atol": 1e-12}`
- **Esperado:** PreprocessingError
- **Aceitação:** error.class == "PreprocessingError"
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes, throughput.records_per_second
- **Timeout:** 120 s; **exige:** nada além do Python

### PRE-016 — distribuição constante: standard

- **Objetivo:** verificar correção numérica e de contrato do pré-processamento
- **Método:** `pre.scaler` sobre `values`
- **Entrada:** `{"case": "constant_standard"}`
- **Variáveis:** independentes `{"condition": "constant_standard"}`; controladas `{"seed": 20261231, "reference_rtol": 1e-12, "roundtrip_rtol": 1e-09, "atol": 1e-12}`
- **Esperado:** scale=1, constant=true, saída 0
- **Aceitação:** run.completed == true; output.matches_expected == true
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes, throughput.records_per_second
- **Timeout:** 120 s; **exige:** nada além do Python

### PRE-017 — distribuição constante: robust

- **Objetivo:** verificar correção numérica e de contrato do pré-processamento
- **Método:** `pre.scaler` sobre `values`
- **Entrada:** `{"case": "constant_robust"}`
- **Variáveis:** independentes `{"condition": "constant_robust"}`; controladas `{"seed": 20261231, "reference_rtol": 1e-12, "roundtrip_rtol": 1e-09, "atol": 1e-12}`
- **Esperado:** scale=1, constant=true, saída 0
- **Aceitação:** run.completed == true; output.matches_expected == true
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes, throughput.records_per_second
- **Timeout:** 120 s; **exige:** nada além do Python

### PRE-018 — distribuição constante: minmax

- **Objetivo:** verificar correção numérica e de contrato do pré-processamento
- **Método:** `pre.scaler` sobre `values`
- **Entrada:** `{"case": "constant_minmax"}`
- **Variáveis:** independentes `{"condition": "constant_minmax"}`; controladas `{"seed": 20261231, "reference_rtol": 1e-12, "roundtrip_rtol": 1e-09, "atol": 1e-12}`
- **Esperado:** saída no limite inferior
- **Aceitação:** run.completed == true; output.matches_expected == true
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes, throughput.records_per_second
- **Timeout:** 120 s; **exige:** nada além do Python

### PRE-019 — outlier extremo não altera mediana e IQR esperados

- **Objetivo:** verificar correção numérica e de contrato do pré-processamento
- **Método:** `pre.scaler` sobre `values`
- **Entrada:** `{"case": "outlier_robust"}`
- **Variáveis:** independentes `{"condition": "outlier_robust"}`; controladas `{"seed": 20261231, "reference_rtol": 1e-12, "roundtrip_rtol": 1e-09, "atol": 1e-12}`
- **Esperado:** parâmetros calculados à mão
- **Aceitação:** run.completed == true; output.matches_expected == true
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes, throughput.records_per_second
- **Timeout:** 120 s; **exige:** nada além do Python

### PRE-020 — fora do intervalo com keep é extrapolado e marcado

- **Objetivo:** verificar correção numérica e de contrato do pré-processamento
- **Método:** `pre.scaler` sobre `values`
- **Entrada:** `{"case": "outlier_minmax_keep"}`
- **Variáveis:** independentes `{"condition": "outlier_minmax_keep"}`; controladas `{"seed": 20261231, "reference_rtol": 1e-12, "roundtrip_rtol": 1e-09, "atol": 1e-12}`
- **Esperado:** flag out_of_range
- **Aceitação:** run.completed == true; output.matches_expected == true
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes, throughput.records_per_second
- **Timeout:** 120 s; **exige:** nada além do Python

### PRE-021 — fora do intervalo com clip é limitado e marcado

- **Objetivo:** verificar correção numérica e de contrato do pré-processamento
- **Método:** `pre.scaler` sobre `values`
- **Entrada:** `{"case": "outlier_minmax_clip"}`
- **Variáveis:** independentes `{"condition": "outlier_minmax_clip"}`; controladas `{"seed": 20261231, "reference_rtol": 1e-12, "roundtrip_rtol": 1e-09, "atol": 1e-12}`
- **Esperado:** flags out_of_range e clipped
- **Aceitação:** run.completed == true; output.matches_expected == true
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes, throughput.records_per_second
- **Timeout:** 120 s; **exige:** nada além do Python

### PRE-022 — fora do intervalo com error é recusado

- **Objetivo:** verificar correção numérica e de contrato do pré-processamento
- **Método:** `pre.scaler` sobre `values`
- **Entrada:** `{"case": "outlier_minmax_error"}`
- **Variáveis:** independentes `{"condition": "outlier_minmax_error"}`; controladas `{"seed": 20261231, "reference_rtol": 1e-12, "roundtrip_rtol": 1e-09, "atol": 1e-12}`
- **Esperado:** PreprocessingError
- **Aceitação:** error.class == "PreprocessingError"
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes, throughput.records_per_second
- **Timeout:** 120 s; **exige:** nada além do Python

### PRE-023 — standard com ddof=1

- **Objetivo:** verificar correção numérica e de contrato do pré-processamento
- **Método:** `pre.scaler` sobre `values`
- **Entrada:** `{"case": "sample_ddof1"}`
- **Variáveis:** independentes `{"condition": "sample_ddof1"}`; controladas `{"seed": 20261231, "reference_rtol": 1e-12, "roundtrip_rtol": 1e-09, "atol": 1e-12}`
- **Esperado:** desvio amostral calculado à mão
- **Aceitação:** run.completed == true; output.matches_expected == true
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes, throughput.records_per_second
- **Timeout:** 120 s; **exige:** nada além do Python

### PRE-024 — variância abaixo da precisão de float

- **Objetivo:** verificar correção numérica e de contrato do pré-processamento
- **Método:** `pre.scaler` sobre `values`
- **Entrada:** `{"case": "underflow_variance"}`
- **Variáveis:** independentes `{"condition": "underflow_variance"}`; controladas `{"seed": 20261231, "reference_rtol": 1e-12, "roundtrip_rtol": 1e-09, "atol": 1e-12}`
- **Esperado:** PreprocessingError
- **Aceitação:** error.class == "PreprocessingError"
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes, throughput.records_per_second
- **Timeout:** 120 s; **exige:** nada além do Python

### PRE-025 — ajuste com ±1e308 excede float

- **Objetivo:** verificar correção numérica e de contrato do pré-processamento
- **Método:** `pre.scaler` sobre `values`
- **Entrada:** `{"case": "overflow_extremes"}`
- **Variáveis:** independentes `{"condition": "overflow_extremes"}`; controladas `{"seed": 20261231, "reference_rtol": 1e-12, "roundtrip_rtol": 1e-09, "atol": 1e-12}`
- **Esperado:** PreprocessingError
- **Aceitação:** error.class == "PreprocessingError"
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes, throughput.records_per_second
- **Timeout:** 120 s; **exige:** nada além do Python

### PRE-026 — NaN recusado

- **Objetivo:** verificar correção numérica e de contrato do pré-processamento
- **Método:** `pre.scaler` sobre `values`
- **Entrada:** `{"case": "nan_input"}`
- **Variáveis:** independentes `{"condition": "nan_input"}`; controladas `{"seed": 20261231, "reference_rtol": 1e-12, "roundtrip_rtol": 1e-09, "atol": 1e-12}`
- **Esperado:** PreprocessingError
- **Aceitação:** error.class == "PreprocessingError"
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes, throughput.records_per_second
- **Timeout:** 120 s; **exige:** nada além do Python

### PRE-027 — infinito recusado

- **Objetivo:** verificar correção numérica e de contrato do pré-processamento
- **Método:** `pre.scaler` sobre `values`
- **Entrada:** `{"case": "inf_input"}`
- **Variáveis:** independentes `{"condition": "inf_input"}`; controladas `{"seed": 20261231, "reference_rtol": 1e-12, "roundtrip_rtol": 1e-09, "atol": 1e-12}`
- **Esperado:** PreprocessingError
- **Aceitação:** error.class == "PreprocessingError"
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes, throughput.records_per_second
- **Timeout:** 120 s; **exige:** nada além do Python

### PRE-028 — booleano recusado

- **Objetivo:** verificar correção numérica e de contrato do pré-processamento
- **Método:** `pre.scaler` sobre `values`
- **Entrada:** `{"case": "bool_input"}`
- **Variáveis:** independentes `{"condition": "bool_input"}`; controladas `{"seed": 20261231, "reference_rtol": 1e-12, "roundtrip_rtol": 1e-09, "atol": 1e-12}`
- **Esperado:** PreprocessingError
- **Aceitação:** error.class == "PreprocessingError"
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes, throughput.records_per_second
- **Timeout:** 120 s; **exige:** nada além do Python

### PRE-029 — texto numérico recusado

- **Objetivo:** verificar correção numérica e de contrato do pré-processamento
- **Método:** `pre.scaler` sobre `values`
- **Entrada:** `{"case": "string_input"}`
- **Variáveis:** independentes `{"condition": "string_input"}`; controladas `{"seed": 20261231, "reference_rtol": 1e-12, "roundtrip_rtol": 1e-09, "atol": 1e-12}`
- **Esperado:** PreprocessingError
- **Aceitação:** error.class == "PreprocessingError"
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes, throughput.records_per_second
- **Timeout:** 120 s; **exige:** nada além do Python

### PRE-030 — inteiro 2**53+1 recusado

- **Objetivo:** verificar correção numérica e de contrato do pré-processamento
- **Método:** `pre.scaler` sobre `values`
- **Entrada:** `{"case": "int_beyond_2_53"}`
- **Variáveis:** independentes `{"condition": "int_beyond_2_53"}`; controladas `{"seed": 20261231, "reference_rtol": 1e-12, "roundtrip_rtol": 1e-09, "atol": 1e-12}`
- **Esperado:** PreprocessingError
- **Aceitação:** error.class == "PreprocessingError"
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes, throughput.records_per_second
- **Timeout:** 120 s; **exige:** nada além do Python

### PRE-031 — campo de IP recusado

- **Objetivo:** verificar correção numérica e de contrato do pré-processamento
- **Método:** `pre.fit` sobre `values`
- **Entrada:** `{"case": "reject_ip"}`
- **Variáveis:** independentes `{"condition": "reject_ip"}`; controladas `{"seed": 20261231, "reference_rtol": 1e-12, "roundtrip_rtol": 1e-09, "atol": 1e-12}`
- **Esperado:** PreprocessingError
- **Aceitação:** error.class == "PreprocessingError"
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes, throughput.records_per_second
- **Timeout:** 120 s; **exige:** nada além do Python

### PRE-032 — campo de porta recusado

- **Objetivo:** verificar correção numérica e de contrato do pré-processamento
- **Método:** `pre.fit` sobre `values`
- **Entrada:** `{"case": "reject_port"}`
- **Variáveis:** independentes `{"condition": "reject_port"}`; controladas `{"seed": 20261231, "reference_rtol": 1e-12, "roundtrip_rtol": 1e-09, "atol": 1e-12}`
- **Esperado:** PreprocessingError
- **Aceitação:** error.class == "PreprocessingError"
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes, throughput.records_per_second
- **Timeout:** 120 s; **exige:** nada além do Python

### PRE-033 — campo booleano recusado

- **Objetivo:** verificar correção numérica e de contrato do pré-processamento
- **Método:** `pre.fit` sobre `values`
- **Entrada:** `{"case": "reject_flag"}`
- **Variáveis:** independentes `{"condition": "reject_flag"}`; controladas `{"seed": 20261231, "reference_rtol": 1e-12, "roundtrip_rtol": 1e-09, "atol": 1e-12}`
- **Esperado:** PreprocessingError
- **Aceitação:** error.class == "PreprocessingError"
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes, throughput.records_per_second
- **Timeout:** 120 s; **exige:** nada além do Python

### PRE-034 — instante recusado

- **Objetivo:** verificar correção numérica e de contrato do pré-processamento
- **Método:** `pre.fit` sobre `values`
- **Entrada:** `{"case": "reject_timestamp"}`
- **Variáveis:** independentes `{"condition": "reject_timestamp"}`; controladas `{"seed": 20261231, "reference_rtol": 1e-12, "roundtrip_rtol": 1e-09, "atol": 1e-12}`
- **Esperado:** PreprocessingError
- **Aceitação:** error.class == "PreprocessingError"
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes, throughput.records_per_second
- **Timeout:** 120 s; **exige:** nada além do Python

### PRE-035 — campo categórico recusado

- **Objetivo:** verificar correção numérica e de contrato do pré-processamento
- **Método:** `pre.fit` sobre `values`
- **Entrada:** `{"case": "reject_category"}`
- **Variáveis:** independentes `{"condition": "reject_category"}`; controladas `{"seed": 20261231, "reference_rtol": 1e-12, "roundtrip_rtol": 1e-09, "atol": 1e-12}`
- **Esperado:** PreprocessingError
- **Aceitação:** error.class == "PreprocessingError"
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes, throughput.records_per_second
- **Timeout:** 120 s; **exige:** nada além do Python

### PRE-036 — campo estrutural recusado

- **Objetivo:** verificar correção numérica e de contrato do pré-processamento
- **Método:** `pre.fit` sobre `values`
- **Entrada:** `{"case": "reject_structural"}`
- **Variáveis:** independentes `{"condition": "reject_structural"}`; controladas `{"seed": 20261231, "reference_rtol": 1e-12, "roundtrip_rtol": 1e-09, "atol": 1e-12}`
- **Esperado:** PreprocessingError
- **Aceitação:** error.class == "PreprocessingError"
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes, throughput.records_per_second
- **Timeout:** 120 s; **exige:** nada além do Python

### PRE-037 — redefinir schema embutido é recusado

- **Objetivo:** verificar correção numérica e de contrato do pré-processamento
- **Método:** `pre.fit` sobre `values`
- **Entrada:** `{"case": "reject_builtin_redefinition"}`
- **Variáveis:** independentes `{"condition": "reject_builtin_redefinition"}`; controladas `{"seed": 20261231, "reference_rtol": 1e-12, "roundtrip_rtol": 1e-09, "atol": 1e-12}`
- **Esperado:** PreprocessingError
- **Aceitação:** error.class == "PreprocessingError"
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes, throughput.records_per_second
- **Timeout:** 120 s; **exige:** nada além do Python

### PRE-038 — valor ausente vira None com aviso

- **Objetivo:** verificar correção numérica e de contrato do pré-processamento
- **Método:** `pre.scaler` sobre `values`
- **Entrada:** `{"case": "missing_value"}`
- **Variáveis:** independentes `{"condition": "missing_value"}`; controladas `{"seed": 20261231, "reference_rtol": 1e-12, "roundtrip_rtol": 1e-09, "atol": 1e-12}`
- **Esperado:** flag missing
- **Aceitação:** run.completed == true; output.matches_expected == true
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes, throughput.records_per_second
- **Timeout:** 120 s; **exige:** nada além do Python

### PRE-039 — on_invalid=null produz None com aviso

- **Objetivo:** verificar correção numérica e de contrato do pré-processamento
- **Método:** `pre.transform` sobre `values`
- **Entrada:** `{"case": "invalid_null_policy"}`
- **Variáveis:** independentes `{"condition": "invalid_null_policy"}`; controladas `{"seed": 20261231, "reference_rtol": 1e-12, "roundtrip_rtol": 1e-09, "atol": 1e-12}`
- **Esperado:** flag invalid
- **Aceitação:** run.completed == true; output.matches_expected == true
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes, throughput.records_per_second
- **Timeout:** 120 s; **exige:** nada além do Python

### PRE-040 — campos originais preservados e entrada não mutada

- **Objetivo:** verificar correção numérica e de contrato do pré-processamento
- **Método:** `pre.transform` sobre `pipeline_spec`
- **Entrada:** `{"records": 1000, "fields": 4, "chain": "log1p,standard,minmax"}`
- **Variáveis:** independentes `{"condition": "log1p,standard,minmax", "records": 1000}`; controladas `{"seed": 20261231, "reference_rtol": 1e-12, "roundtrip_rtol": 1e-09, "atol": 1e-12}`
- **Esperado:** entrada idêntica; original preservado
- **Aceitação:** run.completed == true; output.input_unchanged == true; output.fields_unchanged == true
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes, throughput.records_per_second
- **Timeout:** 120 s; **exige:** nada além do Python

### PRE-041 — JSON ida-e-volta preserva parâmetros e saída

- **Objetivo:** verificar correção numérica e de contrato do pré-processamento
- **Método:** `pre.serialize` sobre `values`
- **Entrada:** `{"case": "roundtrip_json"}`
- **Variáveis:** independentes `{"condition": "roundtrip_json"}`; controladas `{"seed": 20261231, "reference_rtol": 1e-12, "roundtrip_rtol": 1e-09, "atol": 1e-12}`
- **Esperado:** mesmo fingerprint e saídas
- **Aceitação:** run.completed == true; output.matches_expected == true
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes, throughput.records_per_second
- **Timeout:** 120 s; **exige:** nada além do Python

### PRE-042 — constante NaN em documento JSON recusada

- **Objetivo:** verificar correção numérica e de contrato do pré-processamento
- **Método:** `pre.serialize` sobre `values`
- **Entrada:** `{"case": "json_nan_constant"}`
- **Variáveis:** independentes `{"condition": "json_nan_constant"}`; controladas `{"seed": 20261231, "reference_rtol": 1e-12, "roundtrip_rtol": 1e-09, "atol": 1e-12}`
- **Esperado:** PreprocessingError
- **Aceitação:** error.class == "PreprocessingError"
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes, throughput.records_per_second
- **Timeout:** 120 s; **exige:** nada além do Python

### PRE-043 — documento acima de 4 MiB recusado

- **Objetivo:** verificar correção numérica e de contrato do pré-processamento
- **Método:** `pre.serialize` sobre `values`
- **Entrada:** `{"case": "oversized_document"}`
- **Variáveis:** independentes `{"condition": "oversized_document"}`; controladas `{"seed": 20261231, "reference_rtol": 1e-12, "roundtrip_rtol": 1e-09, "atol": 1e-12}`
- **Esperado:** PreprocessingError
- **Aceitação:** error.class == "PreprocessingError"
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes, throughput.records_per_second
- **Timeout:** 120 s; **exige:** nada além do Python

### PRE-044 — robust recarregado não continua o ajuste

- **Objetivo:** verificar correção numérica e de contrato do pré-processamento
- **Método:** `pre.serialize` sobre `values`
- **Entrada:** `{"case": "robust_reload_partial_fit"}`
- **Variáveis:** independentes `{"condition": "robust_reload_partial_fit"}`; controladas `{"seed": 20261231, "reference_rtol": 1e-12, "roundtrip_rtol": 1e-09, "atol": 1e-12}`
- **Esperado:** PreprocessingError
- **Aceitação:** error.class == "PreprocessingError"
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes, throughput.records_per_second
- **Timeout:** 120 s; **exige:** nada além do Python

### PRE-045 — standard recarregado continua o ajuste

- **Objetivo:** verificar correção numérica e de contrato do pré-processamento
- **Método:** `pre.serialize` sobre `values`
- **Entrada:** `{"case": "standard_reload_partial_fit"}`
- **Variáveis:** independentes `{"condition": "standard_reload_partial_fit"}`; controladas `{"seed": 20261231, "reference_rtol": 1e-12, "roundtrip_rtol": 1e-09, "atol": 1e-12}`
- **Esperado:** igual ao ajuste único
- **Aceitação:** run.completed == true; output.matches_expected == true
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes, throughput.records_per_second
- **Timeout:** 120 s; **exige:** nada além do Python

### PRE-046 — repetir a transformação dá o mesmo resultado

- **Objetivo:** verificar correção numérica e de contrato do pré-processamento
- **Método:** `pre.transform` sobre `pipeline_spec`
- **Entrada:** `{"records": 10000, "fields": 4, "chain": "log1p,robust"}`
- **Variáveis:** independentes `{"condition": "log1p,robust", "records": 10000}`; controladas `{"seed": 20261231, "reference_rtol": 1e-12, "roundtrip_rtol": 1e-09, "atol": 1e-12}`
- **Esperado:** saída determinística
- **Aceitação:** run.completed == true; output.digest_stable == true; output.records == "fixture.records"
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes, throughput.records_per_second
- **Timeout:** 120 s; **exige:** nada além do Python

### PRE-047 — mesma referência gera o mesmo fingerprint

- **Objetivo:** verificar correção numérica e de contrato do pré-processamento
- **Método:** `pre.fit` sobre `values`
- **Entrada:** `{"case": "same_reference_same_fingerprint"}`
- **Variáveis:** independentes `{"condition": "same_reference_same_fingerprint"}`; controladas `{"seed": 20261231, "reference_rtol": 1e-12, "roundtrip_rtol": 1e-09, "atol": 1e-12}`
- **Esperado:** fingerprints iguais
- **Aceitação:** run.completed == true; output.matches_expected == true
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes, throughput.records_per_second
- **Timeout:** 120 s; **exige:** nada além do Python

### PRE-048 — mudar a população muda parâmetros e fingerprint

- **Objetivo:** verificar correção numérica e de contrato do pré-processamento
- **Método:** `pre.fit` sobre `values`
- **Entrada:** `{"case": "changed_reference"}`
- **Variáveis:** independentes `{"condition": "changed_reference"}`; controladas `{"seed": 20261231, "reference_rtol": 1e-12, "roundtrip_rtol": 1e-09, "atol": 1e-12}`
- **Esperado:** fingerprints diferentes
- **Aceitação:** run.completed == true; output.matches_expected == true
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes, throughput.records_per_second
- **Timeout:** 120 s; **exige:** nada além do Python

### PRE-049 — permutar a referência não muda os quantis

- **Objetivo:** verificar correção numérica e de contrato do pré-processamento
- **Método:** `pre.fit` sobre `values`
- **Entrada:** `{"case": "permuted_reference_robust"}`
- **Variáveis:** independentes `{"condition": "permuted_reference_robust"}`; controladas `{"seed": 20261231, "reference_rtol": 1e-12, "roundtrip_rtol": 1e-09, "atol": 1e-12}`
- **Esperado:** parâmetros iguais
- **Aceitação:** run.completed == true; output.matches_expected == true
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes, throughput.records_per_second
- **Timeout:** 120 s; **exige:** nada além do Python

### PRE-050 — ultrapassar max_samples falha, sem amostragem silenciosa

- **Objetivo:** verificar correção numérica e de contrato do pré-processamento
- **Método:** `pre.scaler` sobre `values`
- **Entrada:** `{"case": "max_samples_exceeded"}`
- **Variáveis:** independentes `{"condition": "max_samples_exceeded"}`; controladas `{"seed": 20261231, "reference_rtol": 1e-12, "roundtrip_rtol": 1e-09, "atol": 1e-12}`
- **Esperado:** PreprocessingError
- **Aceitação:** error.class == "PreprocessingError"
- **Medidas:** time.wall_seconds, memory.rss_peak_bytes, throughput.records_per_second
- **Timeout:** 120 s; **exige:** nada além do Python
