"""Visão em dicionários dos streams TCP remontados.

Mantém o contrato histórico de ``reconstruct_tcp_streams``; o trabalho é feito
por :mod:`traffic.reassembly`.
"""

from __future__ import annotations

from traffic.pcap import PcapPacket
from traffic.reassembly import reassemble_tcp


def reconstruct_tcp_streams(packets: list[PcapPacket], *, linktype: int = 1) -> list[dict]:
    """Remonta os streams TCP e os devolve ordenados por extremos e sessão."""
    streams = reassemble_tcp(packets, linktype=linktype).streams
    streams.sort(key=lambda stream: (stream.endpoints, stream.session))
    return [stream.to_dict() for stream in streams]
