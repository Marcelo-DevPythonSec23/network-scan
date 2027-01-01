"""Vocabulário fechado do catálogo: operações, geradores de entrada e métricas.

Um caso só pode referenciar o que está declarado aqui. Cada operação aponta para
símbolos reais do NEXUS (``módulo:atributo``), verificados por importação.
"""

from __future__ import annotations

from typing import NamedTuple


class Operation(NamedTuple):
    targets: tuple[str, ...]
    boundary: str  # o que fica dentro do cronômetro


def _op(targets: str, boundary: str) -> Operation:
    return Operation(tuple(targets.split()), boundary)


OPERATIONS: dict[str, Operation] = {
    "pcap.read": _op("traffic.pcap:read_capture", "abrir e carregar o arquivo inteiro (inclui E/S)"),
    "pcap.stream": _op("traffic.pcap:CaptureReader", "iterar o arquivo sem reter pacotes (inclui E/S)"),
    "segments.extract": _op("traffic.segments:iter_tcp_segments", "extrair segmentos de pacotes já em memória"),
    "native.parse_batch": _op("traffic.native_fast:parse_tcp_batch", "um lote de quadros já em memória"),
    "reassembly.run": _op("traffic.reassembly:reassemble_tcp", "remontar pacotes já em memória"),
    "reassembly.feed": _op("traffic.reassembly:TcpReassembler", "uma chamada de feed por segmento"),
    "flows.build": _op("traffic.flows:build_flows", "construir fluxos de pacotes em memória"),
    "flows.aggregate": _op("traffic.flows:aggregate_flows", "agregar fluxos já construídos"),
    "dissect.packets": _op("traffic.dissect.engine:DissectionEngine", "dissecar pacotes em memória"),
    "dissect.stream": _op("traffic.dissect.engine:DissectionEngine", "dissecar streams já remontados"),
    "analyze.capture": _op("traffic.analysis:analyze_capture", "análise completa de pacotes em memória"),
    "analyze.incremental": _op("traffic.analysis:TrafficAnalyzer", "feed por pacote e finish"),
    "diagnostics.evaluate": _op("traffic.diagnostics:Diagnostics", "aplicar regras a streams/transações já prontos"),
    "report.build": _op("reporting.report:build_traffic_report", "montar o dicionário do relatório"),
    "report.render": _op("reporting.report:generate_traffic_report", "serializar relatório já montado"),
    "csv.render": _op("reporting.csv_safe:csv_text", "serializar linhas já em memória"),
    "capture.write": _op("traffic.writer:make_writer traffic.writer:open_exclusive", "gravar pacotes em arquivo (inclui E/S)"),
    "filters.apply": _op("traffic.filters:apply_filters", "filtrar pacotes em memória"),
    "pipeline.replay": _op("traffic.pipeline:CapturePipeline traffic.pipeline:FileSource", "run() completo a partir de arquivo"),
    "pipeline.live": _op("traffic.pipeline:CapturePipeline traffic.pipeline:LiveSource traffic.libpcap_backend:LiveCapture",
                         "do envio controlado ao fim do run(); loopback em namespace isolado"),
    "cli.monitor": _op("main:main", "processo completo 'traffic monitor --read' (inclui partida do interpretador)"),
    "config.parse": _op("traffic.config:parse_config traffic.config:load_config", "validar a configuração"),
    "plugin.load": _op("traffic.dissect.registry:Registry", "carregar um arquivo de plugin"),
    "pre.scaler": _op("preprocessing.base:create", "ajustar ou aplicar um único algoritmo"),
    "pre.fit": _op("preprocessing.pipeline:Pipeline", "Pipeline.fit/partial_fit sobre registros em memória"),
    "pre.transform": _op("preprocessing.pipeline:Pipeline", "Pipeline.transform sobre registros em memória"),
    "pre.inverse": _op("preprocessing.pipeline:Pipeline", "inverse_record sobre registros já transformados"),
    "pre.serialize": _op("preprocessing.serialization:write_pipeline preprocessing.serialization:load_pipeline",
                         "serializar ou carregar um pipeline ajustado"),
    "pre.records": _op("preprocessing.records:jsonl_records preprocessing.records:flow_records",
                       "converter a entrada em registros"),
}


class Fixture(NamedTuple):
    params: frozenset[str]
    truth: frozenset[str]  # gabarito que o gerador fornece, independente do código testado
    description: str


def _fx(params: str, truth: str, description: str) -> Fixture:
    return Fixture(frozenset(params.split()), frozenset(truth.split()), description)


FIXTURES: dict[str, Fixture] = {
    "tcp_bulk": _fx("connections segments payload ip_version format",
                    "packets tcp_segments flows payload_bytes",
                    "conexões TCP íntegras: handshake, dados servidor→cliente, encerramento"),
    "tcp_impaired": _fx("connections segments retransmit_pct reorder_pct loss_pct",
                        "packets tcp_segments flows",
                        "tcp_bulk com reenvios, reordenação e perdas em posições sorteadas"),
    "udp_datagrams": _fx("datagrams payload flows ip_version", "packets flows",
                         "datagramas UDP sem protocolo de aplicação"),
    "dns_exchanges": _fx("transactions answers transport", "packets dns_transactions",
                         "pares consulta/resposta DNS"),
    "http_exchanges": _fx("connections requests body framing status", "packets flows http_transactions",
                          "requisições e respostas HTTP/1.1"),
    "tls_handshakes": _fx("sessions version extensions", "packets flows tls_sessions",
                          "handshakes TLS em texto claro até a cifragem"),
    "mixed_traffic": _fx("packets tcp_pct udp_pct arp_pct vlan_pct", "packets tcp_segments",
                         "mistura de protocolos em proporções fixas"),
    "many_hosts": _fx("hosts flows_per_host", "packets flows hosts", "muitos endereços distintos"),
    "protocol_diversity": _fx("protocols packets", "packets protocols",
                              "N protocolos distintos em partes iguais"),
    "event_rich": _fx("connections event_pct", "packets flows expected_findings",
                      "conexões em que uma fração fixa contém uma anomalia construída"),
    "records": _fx("records distribution", "records", "valores numéricos sintéticos por campo"),
    "pipeline_spec": _fx("records fields chain", "records fields",
                         "registros mais especificação de pipeline"),
    "values": _fx("case", "expected", "vetor pequeno escrito à mão com resultado calculado à parte"),
    "rule_scenario": _fx("rule positive negative", "expected_rule",
                         "par de capturas construído a partir da semântica do protocolo: com e sem a condição"),
    "fault_input": _fx("fault", "locator", "entrada com um defeito injetado em local conhecido"),
    "broken_capture": _fx("fault format", "valid_packets", "captura com um defeito estrutural"),
    "broken_packet": _fx("fault", "packets", "quadro malformado entre pacotes válidos"),
    "environment_fault": _fx("fault", "expected", "falha controlada de arquivo, limite ou interrupção"),
    "live_stream": _fx("rate_pps packets payload flows protocol pattern", "sent",
                       "tráfego numerado, emitido no loopback de um namespace isolado"),
    "report_input": _fx("findings flows", "findings flows", "resultado de análise com tamanhos fixos"),
}

METRICS: dict[str, str] = {
    "run.completed": "a operação terminou sem exceção nem timeout",
    "run.samples": "número de medições válidas (processos independentes)",
    "time.wall_seconds": "time.perf_counter na fronteira da operação",
    "time.cpu_seconds": "getrusage(user+system) na mesma fronteira",
    "throughput.packets_per_second": "pacotes / time.wall_seconds",
    "throughput.records_per_second": "registros / time.wall_seconds",
    "throughput.bytes_per_second": "bytes de entrada / time.wall_seconds",
    "latency.samples": "amostras brutas por evento, em segundos; percentis por posto mais próximo",
    "latency.count": "número de amostras de latência dentro da execução",
    "memory.rss_initial_bytes": "RSS antes da operação",
    "memory.rss_peak_bytes": "pico de RSS do processo (VmHWM)",
    "memory.rss_final_bytes": "RSS após a operação e gc.collect",
    "memory.python_peak_bytes": "pico de tracemalloc (não cobre alocação nativa)",
    "memory.growth_bytes_per_unit": "inclinação do RSS em função da unidade processada",
    "output.packets": "pacotes presentes no resultado",
    "output.tcp_segments": "segmentos TCP extraídos",
    "output.flows": "fluxos no resultado",
    "output.hosts": "endereços distintos no resultado",
    "output.protocols": "protocolos distintos reconhecidos",
    "output.dns_transactions": "transações DNS no resultado",
    "output.http_transactions": "transações HTTP no resultado",
    "output.tls_sessions": "sessões TLS no resultado",
    "output.findings": "achados no resultado",
    "output.records": "registros produzidos",
    "output.digest_stable": "mesmo SHA-256 do resultado canônico, excluídos os campos de tempo e de recursos, em todas as repetições",
    "output.matches_reference": "igual à implementação de referência dentro da tolerância",
    "output.matches_expected": "igual ao gabarito escrito à mão, dentro da tolerância",
    "output.input_unchanged": "a entrada é idêntica antes e depois",
    "output.warnings": "avisos emitidos pelo leitor",
    "output.malformed": "extraction.malformed_packets",
    "output.flags": "avisos por campo do pipeline",
    "output.fields_unchanged": "campos fora do pipeline não aparecem transformados",
    "diagnostic.detected_positive": "a regra esperada disparou no cenário com a condição",
    "diagnostic.fired_negative": "a regra disparou no controle sem a condição",
    "diagnostic.evidence_complete": "achado com packets e evidence não vazios",
    "diagnostic.latency_seconds": "do envio do pacote que completa a condição ao evento emitido",
    "error.class": "classe da exceção levantada",
    "error.message": "texto da exceção ou do aviso",
    "data.preserved": "arquivos preexistentes com o mesmo SHA-256",
    "data.leaked_threads": "threads vivas além das iniciais",
    "live.sent": "pacotes efetivamente enviados pelo gerador",
    "live.captured": "statistics.captured_packets",
    "live.analyzed": "statistics.analyzed_packets",
    "live.dropped_queue": "statistics.loss.queue",
    "live.dropped_kernel": "perda informada pela libpcap",
    "live.queue_high_water": "statistics.queue.high_water",
    "live.end_reason": "PipelineReport.reason",
    "live.evicted_flows": "statistics.evicted_flows",
    "live.unaccounted": "captured - analyzed - dropped_queue",
}

CAPABILITIES = {"numpy", "sklearn", "libpcap", "userns", "native", "non_root"}
FAILURE_CLASSES = ("assertion_failed", "crash", "timeout", "resource_limit",
                   "missing_capability", "harness_error")
OPERATORS = ("==", "!=", "<=", ">=", ">", "contains", "close")
