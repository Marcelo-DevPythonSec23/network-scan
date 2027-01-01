"""Grupo B: memória e consumo de recursos.

RSS e tracemalloc são registrados separadamente: o segundo não enxerga alocações
nativas.
"""

from experiments.cases import OK, Group, same

G = Group("MEM", 600)
RSS = "memory.rss_initial_bytes memory.rss_peak_bytes memory.rss_final_bytes"
PY = RSS + " memory.python_peak_bytes"
SLOPE = PY + " memory.growth_bytes_per_unit"


def bulk(connections=1, segments=20000, payload=1448, fmt="pcap"):
    return {"connections": connections, "segments": segments, "payload": payload,
            "ip_version": 4, "format": fmt}


def add(text, operation, fixture, params, *, accept=(), independent=None, measure=PY, requires="",
        timeout=None):
    G.add(text, operation=operation, fixture=fixture, params=params, independent=independent,
          measure=measure, requires=requires, timeout=timeout,
          objective="atribuir o consumo de memória a uma etapa e a uma variável",
          expected="operação concluída com todas as medidas de memória presentes",
          accept=[OK, *accept])


# linha de base do processo
add("RSS de base: importação e leitura de captura mínima", "pcap.read", "tcp_bulk", bulk(segments=1),
    independent={"state": "baseline"}, measure=RSS)
add("RSS de base: análise de captura mínima", "analyze.capture", "tcp_bulk", bulk(segments=1),
    independent={"state": "baseline_analyze"}, measure=RSS)
# parsing por formato e forma de leitura, em dois tamanhos de registro
for fmt in ("pcap", "pcapng"):
    for op in ("pcap.read", "pcap.stream"):
        for payload in (64, 1448):
            add(f"memória da leitura {fmt.upper()} ({op}), payload {payload} B", op, "tcp_bulk",
                bulk(payload=payload, fmt=fmt), accept=[same("output.packets", "packets")],
                independent={"format": fmt, "reader": op, "payload": payload})
# crescimento por unidade processada
for unit, op, fixture, params in (
        ("pacote", "analyze.incremental", "tcp_bulk", bulk(segments=100000)),
        ("fluxo", "flows.build", "tcp_bulk", bulk(connections=20000, segments=1)),
        ("fluxo (análise completa)", "analyze.capture", "tcp_bulk", bulk(connections=20000, segments=1)),
        ("transação DNS", "analyze.capture", "dns_exchanges",
         {"transactions": 50000, "answers": 1, "transport": "udp"}),
        ("transação HTTP", "analyze.capture", "http_exchanges",
         {"connections": 100, "requests": 500, "body": 100, "framing": "content-length", "status": 200}),
        ("sessão TLS", "analyze.capture", "tls_handshakes",
         {"sessions": 10000, "version": "1.3", "extensions": "sni"})):
    add(f"crescimento de memória por {unit}", op, fixture, params, independent={"unit": unit},
        measure=SLOPE)
# reassembly
for label, retr, reorder, loss in (("sem defeitos", 0, 0, 0), ("10% reenvios", 10, 0, 0),
                                   ("20% reordenação", 0, 20, 0), ("1% perdas", 0, 0, 1)):
    add(f"memória do reassembly: {label}", "reassembly.run", "tcp_impaired",
        {"connections": 50, "segments": 1000, "retransmit_pct": retr, "reorder_pct": reorder,
         "loss_pct": loss}, independent={"impairment": label})
for state, segments in (("stream único grande", 100000), ("stream único pequeno", 10000)):
    add(f"memória do reassembly: {state}", "reassembly.run", "tcp_bulk", bulk(segments=segments),
        independent={"stream": state})
# pipeline contínuo
for capacity in (100, 20000, 100000):
    add(f"memória da fila com capacidade {capacity} e consumidor lento", "pipeline.replay", "tcp_bulk",
        bulk(), accept=[("live.queue_high_water", "<=", capacity)], measure=RSS,
        independent={"queue_packets": capacity, "consumer_delay_us": 50})
for seconds in (60, 600):
    add(f"captura contínua por {seconds} s: série temporal de RSS", "pipeline.live", "live_stream",
        {"rate_pps": 2000, "packets": 2000 * seconds, "payload": 200, "flows": 100,
         "protocol": "udp", "pattern": "constant"}, independent={"duration_s": seconds},
        measure=SLOPE, requires="libpcap userns", timeout=seconds + 300)
add("rotatividade de conexões curtas: memória retida com expiração", "analyze.incremental",
    "tcp_bulk", bulk(connections=20000, segments=2), independent={"retention": "expire"}, measure=SLOPE)
add("limite max_stream_bytes sob stream que não termina", "pipeline.replay", "tcp_bulk",
    bulk(segments=100000), independent={"max_stream_bytes": 1048576}, measure=RSS)
add("limite max_flows sob excesso de fluxos", "pipeline.replay", "tcp_bulk",
    bulk(connections=20000, segments=1), accept=[("live.evicted_flows", ">", 0)],
    independent={"max_flows": 1000}, measure=RSS)
# pré-processamento
for scaler in ("standard", "minmax", "robust"):
    for records in (10000, 500000):
        add(f"memória do ajuste {scaler} com {records} registros", "pre.fit", "pipeline_spec",
            {"records": records, "fields": 1, "chain": scaler},
            accept=[same("output.records", "records")],
            independent={"algorithm": scaler, "records": records}, measure=SLOPE)
add("parâmetros persistidos: pipeline com 1 campo", "pre.serialize", "pipeline_spec",
    {"records": 1000, "fields": 1, "chain": "log1p,robust"}, independent={"fields": 1})
add("parâmetros persistidos: pipeline com 256 campos", "pre.serialize", "pipeline_spec",
    {"records": 1000, "fields": 256, "chain": "log1p,robust"}, independent={"fields": 256})
add("memória da transformação sob demanda (gerador)", "pre.transform", "pipeline_spec",
    {"records": 500000, "fields": 4, "chain": "log1p,standard"}, independent={"consumption": "lazy"})
# relatórios
for fmt in ("json", "csv"):
    add(f"memória da renderização {fmt.upper()}", "report.render", "report_input",
        {"findings": 20000, "flows": 50000}, independent={"output_format": fmt})
# repetição, limpeza e carga crescente
for op, fixture, params in (("analyze.capture", "tcp_bulk", bulk(connections=100, segments=200)),
                            ("pre.fit", "pipeline_spec", {"records": 20000, "fields": 4, "chain": "robust"})):
    add(f"30 execuções no mesmo processo: {op}", op, fixture, params,
        independent={"iterations": 30}, measure=SLOPE)
for fault, op in (("truncated_capture", "pcap.read"), ("plugin_raises", "plugin.load"),
                  ("source_raises_midway", "pipeline.replay")):
    add(f"memória após exceção: {fault}", op, "environment_fault", {"fault": fault},
        independent={"cleanup_after": fault}, measure=RSS)
for records in (1000, 100000):
    add(f"memória do conversor de registros JSONL, {records} linhas", "pre.records", "records",
        {"records": records, "distribution": "lognormal"}, independent={"lines": records})
add("memória da análise HTTP com corpos de 1 MB", "analyze.capture", "http_exchanges",
    {"connections": 100, "requests": 1, "body": 1000000, "framing": "content-length", "status": 200},
    independent={"body": 1000000})
add("memória da montagem do dicionário de relatório", "report.build", "report_input",
    {"findings": 20000, "flows": 50000}, independent={"stage": "build"})
CASES = G.cases
