"""Seleção e apresentação de streams TCP (Follow Stream)."""

from __future__ import annotations

import os

from traffic.filters import apply_filters, canonical_host, parse_filter_expression
from traffic.pcap import PcapPacket
from traffic.reassembly import CLIENT_TO_SERVER, StreamGap, TcpStream

_PRINTABLE = {code: chr(code) for code in range(0x20, 0x7F)}


def printable(data: bytes, *, keep_newlines: bool = False) -> str:
    """Texto seguro para terminal: sem sequências de escape vindas da rede."""
    allowed = {**_PRINTABLE, 0x0A: "\n", 0x09: "\t"} if keep_newlines else _PRINTABLE
    return "".join(allowed.get(byte, ".") for byte in data)


def hexdump(data: bytes, *, offset: int = 0, indent: str = "") -> str:
    lines = []
    for start in range(0, len(data), 16):
        row = data[start : start + 16]
        lines.append(f"{indent}{offset + start:08x}  {row.hex(' '):<47}  {printable(row)}")
    return "\n".join(lines)


def select_streams(
    streams: list[TcpStream], packets: list[PcapPacket], *, linktype: int = 1,
    host: str | None = None, port: int | None = None, protocol: str | None = None,
    contains: str | None = None, filter_expr: str | None = None,
) -> list[TcpStream]:
    """Escolhe conexões inteiras.

    Os critérios selecionam streams, nunca pacotes: descartar pacotes antes da
    remontagem criaria lacunas inexistentes. ``contains`` procura no conteúdo
    remontado e por isso encontra textos divididos entre segmentos.
    """
    parsed = parse_filter_expression(filter_expr)
    host = host or parsed["host"]  # type: ignore[assignment]
    host = canonical_host(str(host)) if host else None
    port = port if port is not None else parsed["port"]  # type: ignore[assignment]
    contains = contains or parsed["contains"]  # type: ignore[assignment]
    protocol = protocol or parsed["protocol"]  # type: ignore[assignment]
    matching: set[int] | None = None
    if protocol and protocol != "tcp":
        matching = {packet.index for packet in
                    apply_filters(packets, protocol=str(protocol), linktype=linktype)}
    needle = contains.lower().encode("utf-8") if contains else b""

    selected = []
    for stream in streams:
        ends = (stream.client, stream.server)
        if host and host not in (ends[0][0], ends[1][0]):
            continue
        if port is not None and port not in (ends[0][1], ends[1][1]):
            continue
        if matching is not None and matching.isdisjoint(stream.packet_indexes):
            continue
        if needle and not any(needle in direction.data.lower()
                              for direction in stream.directions.values()):
            continue
        selected.append(stream)
    return selected


def render_conversation(stream: TcpStream, *, view: str = "ascii",
                        direction: str = "both") -> str:
    """Conversa em ordem de entrega, com lacunas e fronteiras explícitas."""
    lines: list[str] = []
    for name, item in stream.conversation():
        if direction != "both" and name != direction:
            continue
        arrow = ">>>" if name == CLIENT_TO_SERVER else "<<<"
        if isinstance(item, StreamGap):
            lines.append(f"{arrow} [LACUNA: {item.length} bytes ausentes em offset "
                         f"{item.offset}; causa observável: {item.cause}]")
            continue
        lines.append(f"{arrow} offset={item.offset} len={item.length} seq={item.seq} "
                     f"pacote=#{item.packet_index} t={item.timestamp:.6f} {item.state}")
        lines.append(hexdump(item.data, offset=item.offset) if view == "hex"
                     else printable(item.data, keep_newlines=True))
    return "\n".join(lines)


def save_raw(stream: TcpStream, prefix: str) -> list[str]:
    """Grava cada sentido em ``PREFIXO.<id>.<sentido>.bin`` sem sobrescrever."""
    paths = []
    for name, direction in stream.directions.items():
        path = f"{prefix}.{stream.stream_id}.{name}.bin"
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "wb") as handle:
            for chunk in direction.chunks:
                handle.write(chunk.data)
        paths.append(path)
    return paths
