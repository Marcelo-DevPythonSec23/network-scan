"""Grupo E: latência. Amostras brutas no harness; o LatencyHistogram interno não é usado."""

from experiments.cases import OK, Group

G = Group("LAT", 300)
MEASURE = "latency.samples time.cpu_seconds"


def bulk(connections=1, segments=20000, payload=1448):
    return {"connections": connections, "segments": segments, "payload": payload,
            "ip_version": 4, "format": "pcap"}


def add(text, operation, fixture, params, *, unit, independent, requires="", accept=()):
    G.add(text, operation=operation, fixture=fixture, params=params, measure=MEASURE,
          independent=independent, requires=requires,
          controlled={"seed": 20261231, "sample_unit": unit, "timer": "perf_counter"},
          objective=f"distribuição de latência por {unit}",
          expected="distribuição completa registrada (mín, p50, p90, p95, p99, máx)",
          accept=[OK, ("latency.count", ">", 1), *accept])


for protocol in ("udp", "tcp"):
    for rate in (1000, 10000):
        add(f"pacote até análise ao vivo, {protocol} a {rate} pps", "pipeline.live", "live_stream",
            {"rate_pps": rate, "packets": 20000, "payload": 200, "flows": 10, "protocol": protocol,
             "pattern": "constant"}, unit="pacote", independent={"protocol": protocol, "rate_pps": rate},
            requires="libpcap userns")
for label, conns in (("1 fluxo", 1), ("10 mil fluxos", 10000)):
    add(f"feed por pacote, {label}", "analyze.incremental", "tcp_bulk",
        bulk(connections=conns, segments=max(20000 // conns, 2)), unit="pacote",
        independent={"flows": conns})
    add(f"construção de fluxos, {label}", "flows.build", "tcp_bulk",
        bulk(connections=conns, segments=max(20000 // conns, 2)), unit="captura",
        independent={"flows": conns, "stage": "flow"})
for label, retr, reorder, loss in (("em ordem", 0, 0, 0), ("reenvios", 10, 0, 0),
                                   ("reordenado", 0, 20, 0), ("com lacunas", 0, 0, 1)):
    add(f"reassembly por segmento: {label}", "reassembly.feed", "tcp_impaired",
        {"connections": 20, "segments": 1000, "retransmit_pct": retr, "reorder_pct": reorder,
         "loss_pct": loss}, unit="segmento", independent={"impairment": label})
for ip in (4, 6):
    add(f"dissecação de pacote UDP IPv{ip}", "dissect.packets", "udp_datagrams",
        {"datagrams": 20000, "payload": 100, "flows": 10, "ip_version": ip}, unit="pacote",
        independent={"protocol": f"udp{ip}"})
for transport in ("udp", "tcp"):
    add(f"conclusão de transação DNS sobre {transport}", "analyze.incremental", "dns_exchanges",
        {"transactions": 5000, "answers": 2, "transport": transport}, unit="transação",
        independent={"dns_transport": transport})
for answers in (1, 30):
    add(f"dissecação DNS com {answers} respostas", "dissect.packets", "dns_exchanges",
        {"transactions": 5000, "answers": answers, "transport": "udp"}, unit="pacote",
        independent={"answers": answers})
for body in (100, 1000000):
    add(f"dissecação de stream HTTP com corpo de {body} B", "dissect.stream", "http_exchanges",
        {"connections": 100, "requests": 1, "body": body, "framing": "content-length", "status": 200},
        unit="stream", independent={"body": body})
add("dissecação de stream HTTP com 100 requisições em pipeline", "dissect.stream", "http_exchanges",
    {"connections": 100, "requests": 100, "body": 100, "framing": "content-length", "status": 200},
    unit="stream", independent={"requests": 100})
for version in ("1.2", "1.3"):
    add(f"dissecação de stream TLS {version}", "dissect.stream", "tls_handshakes",
        {"sessions": 2000, "version": version, "extensions": "sni,alpn"}, unit="stream",
        independent={"tls_version": version})
for pct in (1, 50):
    add(f"produção de diagnóstico com {pct}% de conexões anômalas", "diagnostics.evaluate",
        "event_rich", {"connections": 5000, "event_pct": pct}, unit="stream",
        independent={"event_pct": pct})
for chain in ("log1p", "standard", "robust", "minmax", "log1p,robust"):
    add(f"transformação por registro: {chain}", "pre.transform", "pipeline_spec",
        {"records": 20000, "fields": 4, "chain": chain}, unit="registro", independent={"chain": chain})
add("transformação inversa por registro", "pre.inverse", "pipeline_spec",
    {"records": 20000, "fields": 4, "chain": "log1p,standard"}, unit="registro",
    independent={"direction": "inverse"})
for records in (100, 100000):
    add(f"execução do ajuste com {records} registros", "pre.fit", "pipeline_spec",
        {"records": records, "fields": 4, "chain": "log1p,robust"}, unit="ajuste",
        independent={"fit_records": records})
for action in ("write", "load"):
    add(f"serialização de pipeline: {action}", "pre.serialize", "pipeline_spec",
        {"records": 1000, "fields": 64, "chain": "log1p,robust"}, unit="documento",
        independent={"action": action})
for findings in (10, 10000):
    add(f"geração de relatório com {findings} achados", "report.build", "report_input",
        {"findings": findings, "flows": findings}, unit="relatório", independent={"size": findings})
    for fmt in ("json", "csv"):
        add(f"exportação {fmt.upper()} com {findings} achados", "report.render", "report_input",
            {"findings": findings, "flows": findings}, unit="relatório",
            independent={"size": findings, "output_format": fmt})
for segments in (100, 20000):
    add(f"processo completo CLI, {segments} segmentos (inclui partida)", "cli.monitor", "tcp_bulk",
        bulk(segments=segments), unit="processo", independent={"cli_segments": segments})
for by in ("port", "interval"):
    add(f"agregação de fluxos por {by}", "flows.aggregate", "many_hosts",
        {"hosts": 2000, "flows_per_host": 5}, unit="agregação", independent={"group_by": by})
for capacity in (100, 20000):
    add(f"execução do pipeline em replay, fila de {capacity}", "pipeline.replay", "tcp_bulk", bulk(),
        unit="execução", independent={"queue_packets": capacity})
for fmt in ("pcap", "pcapng"):
    add(f"gravação por pacote em {fmt.upper()}", "capture.write", "tcp_bulk",
        {**bulk(), "format": fmt}, unit="pacote", independent={"write_format": fmt})
add("conversão de linha JSONL em registro", "pre.records", "records",
    {"records": 20000, "distribution": "lognormal"}, unit="linha", independent={"stage": "records"})
CASES = G.cases
