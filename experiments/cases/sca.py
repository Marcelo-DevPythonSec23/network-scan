"""Grupo F: escalabilidade. Dez dimensões, cinco níveis cada, para ajuste log-log."""

from experiments.cases import OK, PERF, Group

G = Group("SCA", 900)


def bulk(connections=1, segments=20000):
    return {"connections": connections, "segments": segments, "payload": 512,
            "ip_version": 4, "format": "pcap"}


DIMENSIONS = (
    ("tamanho da captura em segmentos de um fluxo", "analyze.capture", "tcp_bulk",
     (2000, 8000, 32000, 128000, 256000), lambda n: bulk(segments=n)),
    ("contagem de pacotes no pipeline contínuo", "pipeline.replay", "mixed_traffic",
     (2000, 8000, 32000, 128000, 256000),
     lambda n: {"packets": n, "tcp_pct": 50, "udp_pct": 35, "arp_pct": 5, "vlan_pct": 10}),
    ("número de fluxos", "analyze.capture", "tcp_bulk", (100, 400, 1600, 6400, 25600),
     lambda n: bulk(connections=n, segments=2)),
    ("número de hosts", "analyze.capture", "many_hosts", (100, 400, 1600, 6400, 25600),
     lambda n: {"hosts": n, "flows_per_host": 2}),
    ("número de transações", "analyze.capture", "dns_exchanges", (500, 2000, 8000, 32000, 128000),
     lambda n: {"transactions": n, "answers": 1, "transport": "udp"}),
    ("diversidade de protocolos", "analyze.capture", "protocol_diversity", (1, 2, 4, 6, 8),
     lambda n: {"protocols": n, "packets": 32000}),
    ("eventos de diagnóstico", "analyze.capture", "event_rich", (0, 10, 25, 50, 100),
     lambda n: {"connections": 5000, "event_pct": n}),
    ("registros de pré-processamento", "pre.fit", "pipeline_spec", (1000, 8000, 64000, 256000, 1000000),
     lambda n: {"records": n, "fields": 4, "chain": "log1p,robust"}),
    ("complexidade do pipeline (campos)", "pre.transform", "pipeline_spec", (1, 4, 16, 64, 256),
     lambda n: {"records": 5000, "fields": n, "chain": "log1p,standard"}),
    ("tamanho do conjunto de referência do robust", "pre.scaler", "records",
     (1000, 10000, 100000, 500000, 1000000), lambda n: {"records": n, "distribution": "lognormal"}),
)
for name, operation, fixture, levels, params in DIMENSIONS:
    for level in levels:
        G.add(f"{name}: nível {level}", operation=operation, fixture=fixture, params=params(level),
              independent={"dimension": name, "level": level},
              objective=f"medir como tempo e memória respondem a: {name}",
              hypothesis="crescimento no máximo linear na dimensão variada",
              expected="execução concluída; o expoente é estimado na análise, sobre os cinco níveis",
              accept=[OK], measure=PERF + " throughput.records_per_second memory.growth_bytes_per_unit")
CASES = G.cases
