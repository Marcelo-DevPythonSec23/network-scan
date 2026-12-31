"""Construção de pacotes para os testes, sem usar o código sob teste."""

import socket
import struct

from traffic.pcap import PcapPacket

CLIENT, SERVER = "10.0.0.1", "10.0.0.2"
FIN, SYN, RST, PSH, ACK = 1, 2, 4, 8, 16


def checksum(data: bytes) -> int:
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack(f">{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def packet(index, time, data, original=None, **extra):
    micros = round(time * 1_000_000)
    return PcapPacket(index, micros // 1_000_000, micros % 1_000_000, len(data),
                      original or len(data), data, **extra)


def ethernet(kind, payload, src=b"\2\0\0\0\0\1", dst=b"\2\0\0\0\0\2"):
    return dst + src + struct.pack(">H", kind) + payload


def ip(protocol, payload, src=CLIENT, dst=SERVER, *, ident=1, fragment=0, options=b"", ttl=64):
    if ":" in src:
        head = struct.pack(">IHBB", 6 << 28, len(payload), protocol, ttl)
        return ethernet(0x86DD, head + socket.inet_pton(socket.AF_INET6, src)
                        + socket.inet_pton(socket.AF_INET6, dst) + payload)
    size = 20 + len(options)
    head = struct.pack(">BBHHHBBH4s4s", 0x40 | size // 4, 0, size + len(payload), ident, fragment,
                       ttl, protocol, 0, socket.inet_aton(src), socket.inet_aton(dst)) + options
    head = head[:10] + struct.pack(">H", checksum(head)) + head[12:]
    return ethernet(0x0800, head + payload)


def udp(payload, sport=40000, dport=53, src=CLIENT, dst=SERVER):
    return ip(17, struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload, src, dst)


def dns_name(text):
    return b"".join(bytes([len(part)]) + part.encode() for part in text.split(".")) + b"\0"


def dns(ident, name="a.test", kind=1, *, response=False, code=0, answers=(), truncated=False):
    flags = (0x8180 if response else 0x0100) | code | (0x0200 if truncated else 0)
    body = struct.pack(">HHHHHH", ident, flags, 1, len(answers), 0, 0)
    body += dns_name(name) + struct.pack(">HH", kind, 1)
    for data in answers:
        body += b"\xc0\x0c" + struct.pack(">HHIH", kind, 1, 60, len(data)) + data
    return body


class Conversation:
    """Escreve uma conexão TCP pacote a pacote, controlando sequência e tempo."""

    def __init__(self, sport=40000, dport=80, *, src=CLIENT, dst=SERVER, start=1000.0, step=0.01):
        self.ends = {"c": (src, sport), "s": (dst, dport)}
        self.seq = {"c": 1000, "s": 5000}
        self.time, self.step = start, step
        self.packets = []

    def add(self, side, flags, payload=b"", *, seq=None, ack=None, window=65000, lost=False):
        other = "s" if side == "c" else "c"
        (src, sport), (dst, dport) = self.ends[side], self.ends[other]
        number = self.seq[side] if seq is None else seq
        reply = (self.seq[other] if ack is None else ack) if flags & ACK else 0
        head = struct.pack(">HHIIBBHHH", sport, dport, number, reply, 0x50, flags, window, 0, 0)
        if not lost:
            self.packets.append(packet(len(self.packets), self.time, ip(6, head + payload, src, dst)))
        self.time += self.step
        if seq is None:
            self.seq[side] += len(payload) + bool(flags & (SYN | FIN))
        return self

    def open(self):
        return self.add("c", SYN).add("s", SYN | ACK).add("c", ACK)

    def client(self, payload, **options):
        return self.add("c", PSH | ACK, payload, **options).add("s", ACK)

    def server(self, payload, **options):
        return self.add("s", PSH | ACK, payload, **options).add("c", ACK)

    def close(self):
        return self.add("c", FIN | ACK).add("s", FIN | ACK).add("c", ACK)


def renumber(*groups):
    """Junta pacotes de várias origens em ordem temporal, com índices novos."""
    rows = sorted((item for group in groups for item in group), key=lambda item: item.timestamp)
    return [PcapPacket(index, row.timestamp_sec, row.timestamp_usec, row.captured_len,
                       row.original_len, row.data) for index, row in enumerate(rows)]
