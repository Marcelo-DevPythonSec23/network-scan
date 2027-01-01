"""Grupo A: vazão e desempenho de processamento."""

from experiments.cases import OK, PERF, Group, same

G = Group("THR", 300)
STABLE = ("output.digest_stable", "==", True)
TP = PERF + " throughput.packets_per_second throughput.bytes_per_second"


def bulk(connections=1, segments=20000, payload=1448, ip_version=4, format="pcap"):
    return {"connections": connections, "segments": segments, "payload": payload,
            "ip_version": ip_version, "format": format}


def mixed(packets=40000, tcp=50, udp=35, arp=5, vlan=10):
    return {"packets": packets, "tcp_pct": tcp, "udp_pct": udp, "arp_pct": arp, "vlan_pct": vlan}


def add(text, operation, fixture, params, accept, *, independent=None, requires="", measure=TP):
    G.add(text, operation=operation, fixture=fixture, params=params, independent=independent,
          requires=requires, measure=measure,
          objective="caracterizar a vazão desta operação sob uma carga definida",
          expected="resultado correto segundo o gabarito; vazão é registrada, sem limiar de aprovação",
          accept=[OK, STABLE, *accept])


PK = [same("output.packets", "packets")]
SEG = [same("output.tcp_segments", "tcp_segments")]
# leitura de arquivo: formato x forma de leitura
for fmt in ("pcap", "pcapng"):
    for op, how in (("pcap.read", "carga completa"), ("pcap.stream", "iteração sem retenção")):
        add(f"leitura {fmt.upper()}: {how}", op, "tcp_bulk", bulk(format=fmt), PK,
            independent={"format": fmt, "reader": op})
# extração TCP: caminho x versão IP
for ip in (4, 6):
    add(f"extração TCP Python puro, IPv{ip}", "segments.extract", "tcp_bulk", bulk(ip_version=ip), SEG,
        independent={"path": "python", "ip_version": ip})
    add(f"extração TCP híbrida (nativa habilitada), IPv{ip}", "segments.extract", "tcp_bulk",
        bulk(ip_version=ip), SEG, independent={"path": "hybrid", "ip_version": ip}, requires="native")
# tamanho de lote nativo
for batch in (1, 32, 256, 4096):
    add(f"parsing nativo em lotes de {batch}", "native.parse_batch", "tcp_bulk", bulk(), PK,
        independent={"batch_size": batch}, requires="native")
for size in (64, 512, 1448):
    add(f"análise completa com payload de {size} B", "analyze.capture", "tcp_bulk", bulk(payload=size),
        SEG, independent={"payload": size})
for count in (2000, 20000, 100000):
    add(f"análise completa de captura com {count} segmentos", "analyze.capture", "tcp_bulk",
        bulk(segments=count), SEG, independent={"segments": count})
for conns in (10, 500, 5000):
    add(f"análise completa com {conns} conexões", "analyze.capture", "tcp_bulk",
        bulk(connections=conns, segments=20000 // conns), [same("output.flows", "flows")],
        independent={"connections": conns})
for label, mix in (("predomínio TCP", (90, 10, 0, 0)), ("predomínio UDP", (10, 90, 0, 0)),
                   ("50% com VLAN", (25, 25, 0, 50))):
    add(f"análise completa, mistura: {label}", "analyze.capture", "mixed_traffic", mixed(40000, *mix),
        PK, independent={"mix": label})
for ip in (4, 6):
    add(f"análise de datagramas UDP IPv{ip}", "analyze.capture", "udp_datagrams",
        {"datagrams": 30000, "payload": 200, "flows": 100, "ip_version": ip},
        [same("output.flows", "flows")], independent={"protocol": "udp", "ip_version": ip})
    add(f"dissecação pacote a pacote, UDP IPv{ip}", "dissect.packets", "udp_datagrams",
        {"datagrams": 30000, "payload": 200, "flows": 100, "ip_version": ip}, PK,
        independent={"protocol": "udp", "ip_version": ip})
for transport in ("udp", "tcp"):
    add(f"dissecação e correlação DNS sobre {transport.upper()}", "analyze.capture", "dns_exchanges",
        {"transactions": 5000, "answers": 2, "transport": transport},
        [same("output.dns_transactions", "dns_transactions")], independent={"transport": transport})
for framing in ("content-length", "chunked"):
    add(f"dissecação HTTP com {framing}", "analyze.capture", "http_exchanges",
        {"connections": 200, "requests": 20, "body": 512, "framing": framing, "status": 200},
        [same("output.http_transactions", "http_transactions")], independent={"framing": framing})
for version in ("1.2", "1.3"):
    add(f"metadados TLS {version}", "analyze.capture", "tls_handshakes",
        {"sessions": 2000, "version": version, "extensions": "sni,alpn"},
        [same("output.tls_sessions", "tls_sessions")], independent={"tls_version": version})
add("construção de fluxos TCP", "flows.build", "tcp_bulk", bulk(connections=1000, segments=20),
    [same("output.flows", "flows")], independent={"stage": "flows"})
for by in ("port", "interval"):
    add(f"agregação de fluxos por {by}", "flows.aggregate", "many_hosts",
        {"hosts": 2000, "flows_per_host": 5}, [], independent={"group_by": by},
        measure=PERF + " throughput.records_per_second")
for state, pct in (("sem anomalias", 0), ("50% das conexões anômalas", 50)):
    add(f"avaliação das regras, {state}", "diagnostics.evaluate", "event_rich",
        {"connections": 5000, "event_pct": pct}, [same("output.findings", "expected_findings")],
        independent={"event_pct": pct}, measure=PERF + " throughput.records_per_second")
for fmt in ("json", "csv", "text"):
    add(f"renderização de relatório {fmt.upper()}", "report.render", "report_input",
        {"findings": 5000, "flows": 10000}, [], independent={"output_format": fmt},
        measure=PERF + " throughput.records_per_second throughput.bytes_per_second")
add("montagem do dicionário de relatório", "report.build", "report_input",
    {"findings": 5000, "flows": 10000}, [], independent={"stage": "build"},
    measure=PERF + " throughput.records_per_second")
for fmt in ("pcap", "pcapng"):
    add(f"gravação de captura {fmt.upper()}", "capture.write", "tcp_bulk", bulk(format=fmt), PK,
        independent={"write_format": fmt})
add("pipeline contínuo em replay de arquivo (modo block)", "pipeline.replay", "tcp_bulk", bulk(),
    [("live.unaccounted", "==", 0), ("live.dropped_queue", "==", 0)], independent={"mode": "replay"})
add("processo completo 'traffic monitor --read'", "cli.monitor", "tcp_bulk", bulk(), [],
    independent={"mode": "process"})
add("análise completa de conexões TCP sobre IPv6", "analyze.capture", "tcp_bulk", bulk(ip_version=6),
    SEG, independent={"ip_version": 6})
add("análise incremental, um feed por pacote", "analyze.incremental", "tcp_bulk", bulk(),
    SEG, independent={"api": "incremental"})
add("serialização CSV de linhas (csv_text)", "csv.render", "report_input",
    {"findings": 50000, "flows": 50000}, [], independent={"stage": "csv_text"},
    measure=PERF + " throughput.records_per_second throughput.bytes_per_second")
CASES = G.cases
