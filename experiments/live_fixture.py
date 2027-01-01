"""Quadros a emitir nos casos ao vivo. O número de quadros gravados é o enviado."""

from __future__ import annotations

from itertools import islice
from pathlib import Path

from experiments import fixtures as fx
from experiments.fixtures import ACK, PSH, dns, udp


def _connections(protocol: str, flows: int, inject: str | None):
    """Conexões de um protocolo, indefinidamente; ``flows`` define a concorrência."""
    number = 0
    while True:
        batch = []
        for _ in range(min(flows, 20000)):
            port = {"tcp": 9000, "http": 80, "tls": 443}[protocol]
            talk = fx.conversation(number, port).open()
            anomaly = inject is not None and number % 50 == 0
            if protocol == "http":
                talk.client(fx.http_request()).server(fx.http_response(500 if anomaly else 200))
            elif protocol == "tls":
                talk.client(fx.client_hello()).server(fx.server_hello())
            else:
                talk.client(b"a" * 100)
                if anomaly:
                    talk.add("s", ACK, window=0).add("s", ACK)
            batch.append([frame for _, frame in fx.rows(talk.close().packets)])
            number += 1
        for position in range(max(map(len, batch))):  # intercala as conexões do lote
            for frames in batch:
                if position < len(frames):
                    yield frames[position]


def _datagrams(protocol: str, flows: int, payload: int, inject: str | None):
    index = 0
    while True:
        if protocol == "dns":
            code = 3 if inject and index % 50 == 0 else 0
            for _, frame in fx.dns_rows(1000, 1, "udp", code):
                yield frame
        else:
            flow = index % flows
            yield udp(b"u" * payload, 1024 + flow, 9999, fx.address(flow + 1), fx.address(1, net=11))
        index += 1


def _frames(protocol: str, flows: int, payload: int, inject: str | None):
    if protocol in ("udp", "dns"):
        return _datagrams(protocol, flows, payload, inject)
    if protocol in ("tcp", "http", "tls"):
        return _connections(protocol, flows, inject)
    sources = [_datagrams("udp", flows, payload, None), _datagrams("dns", flows, payload, None),
               _connections("tcp", flows, None), _connections("http", flows, None),
               _connections("tls", flows, None)]

    def mixed():
        while True:
            for source in sources:
                yield next(source)
    return mixed()


def live_stream(folder: Path, p: dict) -> dict:
    kind, _, value = p["pattern"].partition(":")
    total, flows = p["packets"], p["flows"]
    inject = value if kind == "inject" else None
    if kind == "lifetime":
        # a duração de uma conexão é (quadros intercalados) / taxa
        seconds = float(value)
        flows = max(1, round(p["rate_pps"] * seconds / 9))
        total = max(total, int(p["rate_pps"] * seconds * 1.2))
    source = _frames(p["protocol"], flows, p["payload"], inject)
    count = fx.write_pcap(folder / "frames.pcap",
                          ((1000.0 + i * 0.00001, frame) for i, frame in enumerate(islice(source, total))))
    return {"sent": count}
