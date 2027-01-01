"""Grupo D: análise de tráfego ao vivo (``traffic monitor``: CapturePipeline + libpcap).

Somente loopback em namespace de rede isolado. Taxa configurada, enviada,
capturada e analisada são registradas separadamente.
"""

from experiments.cases import OK, Group

G = Group("LIV", 180)
MEASURE = ("live.sent live.captured live.analyzed live.dropped_queue live.dropped_kernel "
           "live.queue_high_water memory.rss_peak_bytes time.cpu_seconds latency.samples")
ACCOUNT = ("live.unaccounted", "==", 0)


def stream(rate=5000, packets=50000, payload=200, flows=10, protocol="udp", pattern="constant"):
    return {"rate_pps": rate, "packets": packets, "payload": payload, "flows": flows,
            "protocol": protocol, "pattern": pattern}


def add(text, params, *, independent, accept=(), measure=MEASURE):
    G.add(text, operation="pipeline.live", fixture="live_stream", params=params,
          independent=independent, requires="libpcap userns", measure=measure,
          objective="observar captura, perda e processamento sob tráfego controlado",
          hypothesis="capturados = analisados + descartados na fila",
          expected="contabilidade fechada; perdas são registradas por estágio, sem serem ocultadas",
          accept=[OK, ACCOUNT, *accept])


for rate in (500, 2000, 5000, 10000, 20000, 50000, 0):
    name = f"{rate} pps" if rate else "taxa máxima do gerador"
    add(f"taxa oferecida: {name}", stream(rate=rate), independent={"rate_pps": rate})
for payload in (18, 64, 512, 1024, 1400):
    add(f"payload de {payload} B", stream(payload=payload), independent={"payload": payload})
for protocol in ("udp", "dns", "tcp", "http", "tls", "mixed"):
    add(f"protocolo: {protocol}", stream(protocol=protocol), independent={"protocol": protocol})
for flows in (1, 100, 1000, 10000):
    add(f"{flows} fluxos simultâneos", stream(flows=flows), independent={"flows": flows})
for seconds in (0.01, 1, 30):
    add(f"conexões TCP com duração de {seconds} s", stream(protocol="tcp", pattern=f"lifetime:{seconds}"),
        independent={"connection_seconds": seconds})
for burst in (100, 1000, 10000, 50000):
    add(f"rajadas de {burst} pacotes", stream(rate=5000, pattern=f"burst:{burst}"),
        independent={"burst": burst})
for capacity in (1, 100, 1000, 20000):
    add(f"fila de capacidade {capacity} a 20000 pps", stream(rate=20000),
        independent={"queue_packets": capacity},
        accept=[("live.queue_high_water", "<=", capacity)])
for delay in (50, 500, 5000):
    add(f"consumidor com atraso injetado de {delay} µs por pacote", stream(),
        independent={"consumer_delay_us": delay})
for gap in (5, 30):
    add(f"tráfego com {gap} s de ociosidade no meio", stream(rate=2000, packets=10000, pattern=f"idle:{gap}"),
        independent={"idle_seconds": gap})
for policy in ("block", "drop"):
    add(f"saturação com backpressure={policy}", stream(rate=0, packets=100000),
        independent={"backpressure": policy, "queue_packets": 1000},
        accept=[("live.dropped_queue", "==", 0)] if policy == "block" else [])
for size in (65536, 4194304, 33554432):
    add(f"buffer de captura do kernel de {size} B", stream(rate=0, payload=1400),
        independent={"buffer_bytes": size})
for rule, protocol in (("dns.nxdomain", "dns"), ("tcp.zero_window", "tcp"), ("http.server_error", "http")):
    add(f"latência de diagnóstico ao vivo: {rule}", stream(rate=2000, protocol=protocol,
        pattern=f"inject:{rule}"), independent={"injected_rule": rule},
        accept=[("output.findings", ">", 0)], measure=MEASURE + " diagnostic.latency_seconds")
for burst in (20000, 50000):
    add(f"recuperação após rajada de {burst}: fase estável posterior", stream(rate=2000,
        packets=burst + 20000, pattern=f"burst_then_steady:{burst}"),
        independent={"recovery_after": burst}, measure=MEASURE + " throughput.packets_per_second")
add("filtro BPF que aceita todo o tráfego gerado", stream(), independent={"bpf": "udp"},
    accept=[("live.captured", ">", 0)])
add("filtro BPF que rejeita todo o tráfego gerado", stream(), independent={"bpf": "tcp port 1"},
    accept=[("live.captured", "==", 0)])
CASES = G.cases
