"""Geradores de entrada e gabaritos, construídos sem chamar o código medido.

Os pacotes usam ``tests/tools/packets.py``, que só depende da estrutura
``PcapPacket``. Saída: arquivos em uma pasta mais ``fixture.json`` com o
gabarito (``truth``) e o SHA-256. Entradas puramente numéricas são geradas no
próprio worker, pela semente.
"""

from __future__ import annotations

import hashlib
import json
import random
import struct
import sys
from pathlib import Path

from experiments.cases import SEED
from tests.tools.packets import (
    ACK, CLIENT, FIN, PSH, RST, SERVER, SYN, Conversation, dns, ethernet, ip, udp,
)

MAGIC = 0xA1B2C3D4


def pcap_header(linktype: int = 1, snaplen: int = 262144) -> bytes:
    return struct.pack("<IHHiIII", MAGIC, 2, 4, 0, 0, snaplen, linktype)


def record(data: bytes, stamp: float, *, captured: int | None = None,
           original: int | None = None) -> bytes:
    micros = round(stamp * 1_000_000)
    return struct.pack("<IIII", micros // 1_000_000, micros % 1_000_000,
                       len(data) if captured is None else captured,
                       len(data) if original is None else original) + data


def write_pcap(path: Path, rows, linktype: int = 1) -> int:
    """``rows``: pares ``(instante, quadro)``, consumidos sob demanda."""
    count = 0
    with open(path, "wb") as handle:
        handle.write(pcap_header(linktype))
        for stamp, data in rows:
            handle.write(record(data, stamp))
            count += 1
    return count


def block(kind: int, body: bytes) -> bytes:
    body += b"\0" * (-len(body) % 4)
    total = len(body) + 12
    return struct.pack("<II", kind, total) + body + struct.pack("<I", total)


def shb() -> bytes:
    return block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))


def idb(linktype: int = 1) -> bytes:
    return block(1, struct.pack("<HHI", linktype, 0, 262144))


def epb(data: bytes, stamp: float, interface: int = 0, captured: int | None = None) -> bytes:
    micros = round(stamp * 1_000_000)
    size = len(data) if captured is None else captured
    return block(6, struct.pack("<IIIII", interface, micros >> 32, micros & 0xFFFFFFFF, size,
                                len(data)) + data)


def write_capture(path: Path, rows, fmt: str = "pcap") -> int:
    if fmt == "pcap":
        return write_pcap(path, rows)
    count = 0
    with open(path, "wb") as handle:
        handle.write(shb() + idb())
        for stamp, data in rows:
            handle.write(epb(data, stamp))
            count += 1
    return count


def rows(packets) -> list[tuple[float, bytes]]:
    return [(p.timestamp, p.data) for p in packets]


def address(number: int, version: int = 4, net: int = 10) -> str:
    if version == 6:
        return f"2001:db8::{net:x}:{number >> 16:x}:{number & 0xFFFF:x}"
    return f"{net}.{(number >> 16) & 255}.{(number >> 8) & 255}.{number & 255}"


def conversation(number: int, dport: int = 80, version: int = 4, **options) -> Conversation:
    return Conversation(1024 + number % 60000, dport, src=address(number + 1, version),
                        dst=address(1, version, 11), start=1000.0 + number * 0.001,
                        step=options.get("step", 0.00001))


# -- blocos TLS (RFC 8446 §4), só o necessário para o handshake em texto claro ------

def _vector(data: bytes, width: int = 2) -> bytes:
    return len(data).to_bytes(width, "big") + data


def _handshake(kind: int, body: bytes) -> bytes:
    message = bytes([kind]) + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + _vector(message)


def _extension(kind: int, data: bytes) -> bytes:
    return struct.pack(">H", kind) + _vector(data)


def client_hello(host: str = "a.test", alpn: bool = False,
                 ciphers: tuple[int, ...] = (0x1301, 0xC02F)) -> bytes:
    extensions = _extension(0, _vector(b"\0" + _vector(host.encode())))
    extensions += _extension(43, _vector(b"\x03\x04\x03\x03\x03\x01", 1))
    if alpn:
        extensions += _extension(16, _vector(_vector(b"h2", 1)))
    suites = b"".join(struct.pack(">H", c) for c in ciphers)
    return _handshake(1, b"\x03\x03" + b"R" * 32 + b"\0" + _vector(suites) + b"\x01\0"
                      + _vector(extensions))


def server_hello(version: str = "1.3", cipher: int = 0x1301) -> bytes:
    legacy = {"1.0": 0x0301, "1.2": 0x0303, "1.3": 0x0303}[version]
    extensions = _extension(43, b"\x03\x04") if version == "1.3" else b""
    return _handshake(2, struct.pack(">H", legacy) + b"S" * 32 + b"\0"
                      + struct.pack(">HB", cipher, 0) + _vector(extensions))


def sealed(size: int) -> bytes:
    return b"\x17\x03\x03" + _vector(b"\x99" * size)


def alert(code: int) -> bytes:
    return b"\x15\x03\x03\x00\x02\x02" + bytes([code])


# -- HTTP --------------------------------------------------------------------------

def http_request(path: str = "/") -> bytes:
    return f"GET {path} HTTP/1.1\r\nHost: a.test\r\n\r\n".encode()


def http_response(status: int = 200, body: bytes = b"ok", framing: str = "content-length",
                  declared: int | None = None) -> bytes:
    head = f"HTTP/1.1 {status} X\r\n".encode()
    if framing == "chunked":
        chunks = b"".join(b"%x\r\n%s\r\n" % (len(body[i:i + 4096]), body[i:i + 4096])
                          for i in range(0, len(body), 4096))
        return head + b"Transfer-Encoding: chunked\r\n\r\n" + chunks + b"0\r\n\r\n"
    size = len(body) if declared is None else declared
    return head + b"Content-Length: %d\r\n\r\n" % size + body


def _segments(talk: Conversation, side: str, data: bytes) -> None:
    send = talk.client if side == "c" else talk.server
    for start in range(0, len(data), 1448):
        send(data[start:start + 1448])


# -- capturas ------------------------------------------------------------------------

def bulk_packets(connections: int, segments: int, payload: int, ip_version: int = 4):
    body = b"x" * payload
    for number in range(connections):
        talk = conversation(number, 9000, ip_version).open()
        for _ in range(segments):
            talk.server(body)
        yield from rows(talk.close().packets)


def tcp_bulk(folder, p):
    count = write_capture(folder / "capture.pcap",
                          bulk_packets(p["connections"], p["segments"], p["payload"], p["ip_version"]),
                          p["format"])
    return {"packets": count, "tcp_segments": count, "flows": p["connections"],
            "payload_bytes": p["connections"] * p["segments"] * p["payload"]}


def tcp_impaired(folder, p):
    rng = random.Random(SEED)
    output: list[tuple[float, bytes]] = []
    for number in range(p["connections"]):
        talk = conversation(number, 9000).open()
        start = len(talk.packets)
        for _ in range(p["segments"]):
            talk.server(b"y" * 500)
        packets = rows(talk.close().packets)
        head, data, tail = packets[:start], packets[start:-3], packets[-3:]
        pairs = [data[i:i + 2] for i in range(0, len(data), 2)]  # (dados, ACK)
        for index in range(len(pairs) - 1):
            if rng.random() * 100 < p["reorder_pct"]:
                pairs[index], pairs[index + 1] = pairs[index + 1], pairs[index]
        body = []
        for pair in pairs:
            if rng.random() * 100 >= p["loss_pct"]:
                body.append(pair[0])
            body.append(pair[1])
            if rng.random() * 100 < p["retransmit_pct"]:
                body.append(pair[0])
        ordered = head + body + tail
        # o instante segue a posição no arquivo
        output += [(1000.0 + number + i * 0.00001, frame) for i, (_, frame) in enumerate(ordered)]
    count = write_pcap(folder / "capture.pcap", output)
    return {"packets": count, "tcp_segments": count, "flows": p["connections"]}


def udp_rows(count: int, payload: int, flows: int, version: int = 4, port: int = 9999):
    body = b"u" * payload
    for index in range(count):
        flow = index % flows
        yield 1000.0 + index * 0.00001, udp(body, 1024 + flow, port, address(flow + 1, version),
                                            address(1, version, 11))


def udp_datagrams(folder, p):
    count = write_pcap(folder / "capture.pcap",
                       udp_rows(p["datagrams"], p["payload"], p["flows"], p["ip_version"]))
    return {"packets": count, "flows": p["flows"]}


def dns_rows(transactions: int, answers: int, transport: str, code: int = 0):
    for index in range(transactions):
        client, sport = address(index % 250 + 1), 1024 + index % 60000
        name, ident = f"h{index}.test", index % 65536
        query = dns(ident, name)
        reply = dns(ident, name, response=True, code=code,
                    answers=[struct.pack(">I", 0x0A000000 + n + 1) for n in range(answers)])
        if transport == "udp":
            yield 1000.0 + index * 0.001, udp(query, sport, 53, client, SERVER)
            yield 1000.0 + index * 0.001 + 0.0005, udp(reply, 53, sport, SERVER, client)
        else:
            talk = Conversation(sport, 53, src=client, dst=SERVER, start=1000.0 + index * 0.001,
                                step=0.00001).open()
            talk.client(struct.pack(">H", len(query)) + query)
            talk.server(struct.pack(">H", len(reply)) + reply)
            yield from rows(talk.close().packets)


def dns_exchanges(folder, p):
    count = write_pcap(folder / "capture.pcap",
                       dns_rows(p["transactions"], p["answers"], p["transport"]))
    return {"packets": count, "dns_transactions": p["transactions"]}


def http_rows(connections: int, requests: int, body: int, framing: str, status: int):
    reply = http_response(status, b"b" * body, framing)
    for number in range(connections):
        talk = conversation(number, 80).open()
        for _ in range(requests):
            talk.client(http_request())
            _segments(talk, "s", reply)
        yield from rows(talk.close().packets)


def http_exchanges(folder, p):
    count = write_pcap(folder / "capture.pcap", http_rows(
        p["connections"], p["requests"], p["body"], p["framing"], p["status"]))
    return {"packets": count, "flows": p["connections"],
            "http_transactions": p["connections"] * p["requests"]}


def tls_rows(sessions: int, version: str, extensions: str):
    alpn = "alpn" in extensions
    for number in range(sessions):
        talk = conversation(number, 443).open()
        talk.client(client_hello(alpn=alpn))
        talk.server(server_hello(version, 0x1301 if version == "1.3" else 0xC02F))
        talk.client(sealed(53))
        yield from rows(talk.close().packets)


def tls_handshakes(folder, p):
    count = write_pcap(folder / "capture.pcap",
                       tls_rows(p["sessions"], p["version"], p["extensions"]))
    return {"packets": count, "flows": p["sessions"], "tls_sessions": p["sessions"]}


def arp_frame(operation: int, sender: int, target: int, mac: bytes = b"\2\0\0\0\0\1") -> bytes:
    body = struct.pack(">HHBBH", 1, 0x0800, 6, 4, operation) + mac + bytes([10, 0, 0, sender])
    return ethernet(0x0806, body + b"\0" * 6 + bytes([10, 0, 0, target]))


def vlan(frame: bytes) -> bytes:
    return frame[:12] + b"\x81\x00\x00\x05" + frame[12:]


def mixed_rows(total: int, shares: dict[str, int]):
    """Proporções exatas; a ordem é embaralhada com semente fixa."""
    kinds = [kind for kind, pct in shares.items() for _ in range(total * pct // 100)]
    random.Random(SEED).shuffle(kinds)
    tcp = sum(kind in ("tcp", "vlan") for kind in kinds)
    stream = iter(bulk_packets(max(tcp // 200 + 1, 1), 100, 200))
    datagrams = udp_rows(len(kinds), 100, 100)
    for index, kind in enumerate(kinds):
        if kind == "udp":
            frame = next(datagrams)[1]
        elif kind == "arp":
            frame = arp_frame(1, 1, 2)
        else:
            frame = next(stream)[1]
            frame = vlan(frame) if kind == "vlan" else frame
        yield 1000.0 + index * 0.00001, frame


def mixed_traffic(folder, p):
    shares = {key: p[f"{key}_pct"] for key in ("tcp", "udp", "arp", "vlan")}
    count = write_pcap(folder / "capture.pcap", mixed_rows(p["packets"], shares))
    segments = p["packets"] * p["tcp_pct"] // 100 + p["packets"] * p["vlan_pct"] // 100
    return {"packets": count, "tcp_segments": segments}


def many_hosts(folder, p):
    def generate():
        index = 0
        for host in range(p["hosts"]):
            for flow in range(p["flows_per_host"]):
                yield 1000.0 + index * 0.00001, udp(b"h", 1024 + flow, 9999, address(host + 1),
                                                    address(1, net=11))
                index += 1
    count = write_pcap(folder / "capture.pcap", generate())
    return {"packets": count, "flows": count, "hosts": p["hosts"] + 1}


def icmp_frame(kind: int, code: int) -> bytes:
    original = ip(17, struct.pack(">HHHH", 40000, 9999, 8, 0))[14:]
    return ip(1, struct.pack(">BBHI", kind, code, 0, 1400) + original, SERVER, CLIENT)


def icmp6_frame() -> bytes:
    return ip(58, struct.pack(">BBHHH", 128, 0, 0, 1, 1), "2001:db8::1", "2001:db8::2")


def protocol_diversity(folder, p):
    def simple(number, port, first, second):
        talk = conversation(number, port).open()
        talk.client(first).server(second)
        return rows(talk.close().packets)

    makers = [
        lambda n: [(0, udp(b"u", 1024 + n % 60000, 9999))],
        lambda n: simple(n, 9000, b"\0\1\2\3", b"\3\2\1\0"),
        lambda n: [(0, icmp_frame(8, 0))],
        lambda n: [(0, arp_frame(1, 1, 2))],
        lambda n: [(0, udp(dns(n % 65536), 1024 + n % 60000, 53))],
        lambda n: simple(n, 80, http_request(), http_response()),
        lambda n: simple(n, 443, client_hello(), server_hello()),
        lambda n: [(0, icmp6_frame())],
    ][:p["protocols"]]

    def generate():
        emitted = [0] * len(makers)
        share, index, number = p["packets"] // len(makers), 0, 0
        while min(emitted) < share:
            for position, make in enumerate(makers):
                if emitted[position] < share:
                    for _, frame in make(number):
                        yield 1000.0 + index * 0.00001, frame
                        index += 1
                        emitted[position] += 1
            number += 1

    count = write_pcap(folder / "capture.pcap", generate())
    return {"packets": count, "protocols": p["protocols"]}


def event_rows(connections: int, event_pct: int):
    events = connections * event_pct // 100
    chosen = set(random.Random(SEED).sample(range(connections), events))
    for number in range(connections):
        talk = conversation(number, 9000).open().client(b"a")
        if number in chosen:
            talk.add("s", ACK, window=0).add("s", ACK)
        yield from rows(talk.close().packets)


def event_rich(folder, p):
    count = write_pcap(folder / "capture.pcap", event_rows(p["connections"], p["event_pct"]))
    return {"packets": count, "flows": p["connections"],
            "expected_findings": p["connections"] * p["event_pct"] // 100}


GENERATORS = {name: globals()[name] for name in (
    "tcp_bulk", "tcp_impaired", "udp_datagrams", "dns_exchanges", "http_exchanges",
    "tls_handshakes", "mixed_traffic", "many_hosts", "protocol_diversity", "event_rich")}
# Geradas no worker a partir da semente (sem arquivo prévio).
IN_MEMORY = {"records": {"records": "records"}, "pipeline_spec": {"records": "records", "fields": "fields"},
             "report_input": {"findings": "findings", "flows": "flows"}, "values": {},
             "environment_fault": {}}


def build(name: str, params: dict, folder: Path) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    if name in IN_MEMORY:
        truth = {key: params[source] for key, source in IN_MEMORY[name].items()}
    else:
        from experiments import faults, live_fixture

        generators = {**GENERATORS, **faults.GENERATORS, "live_stream": live_fixture.live_stream}
        truth = generators[name](folder, params)
    digest = hashlib.sha256(json.dumps([name, params, SEED], sort_keys=True).encode())
    for path in sorted(folder.iterdir()):
        if path.name != "fixture.json":
            digest.update(path.name.encode())
            with open(path, "rb") as handle:
                while chunk := handle.read(1 << 20):
                    digest.update(chunk)
    (folder / "fixture.json").write_text(json.dumps(
        {"name": name, "params": params, "truth": truth, "sha256": digest.hexdigest()}), encoding="utf-8")


if __name__ == "__main__":
    build(sys.argv[1], json.loads(sys.argv[2]), Path(sys.argv[3]))
