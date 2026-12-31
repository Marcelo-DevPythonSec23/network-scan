"""Registros de métricas a partir das estruturas do módulo ``traffic``.

Somente metadados e contadores; payloads nunca entram. Uma métrica indefinida
(taxa de um fluxo sem duração) é ``None``, não zero nem infinito.
"""

from __future__ import annotations

from typing import BinaryIO, Iterable, Iterator

from preprocessing.errors import PreprocessingError
from preprocessing.schema import BUILTIN
from preprocessing.serialization import strict_loads
from traffic.analysis import build_timeline
from traffic.flows import FlowStats, aggregate_flows
from traffic.pcap import PcapPacket

MAX_LINE_BYTES = 1024 * 1024


def flow_records(flows: Iterable[FlowStats]) -> Iterator[dict]:
    for flow in flows:
        duration = flow.duration_seconds
        yield {
            "key": flow.key, "protocol": flow.protocol,
            "src_ip": flow.src_ip, "src_port": flow.src_port,
            "dst_ip": flow.dst_ip, "dst_port": flow.dst_port,
            "service": flow.service, "application": flow.application, "state": flow.state,
            "first_seen": flow.first_seen, "last_seen": flow.last_seen,
            "duration_seconds": duration,
            "bytes_per_second": flow.bytes_total / duration if duration > 0 else None,
            "packets_per_second": flow.packet_count / duration if duration > 0 else None,
            "handshake_seconds": flow.handshake_seconds,
            "packet_count": flow.packet_count, "bytes_total": flow.bytes_total,
            "packets_a_to_b": flow.packets_a_to_b, "bytes_a_to_b": flow.bytes_a_to_b,
            "packets_b_to_a": flow.packets_b_to_a, "bytes_b_to_a": flow.bytes_b_to_a,
            "retransmissions": flow.retransmissions, "out_of_order": flow.out_of_order,
            "tcp_resets": flow.tcp_rst, "incomplete_handshake": flow.incomplete_handshake,
        }


def packet_records(packets: Iterable[PcapPacket]) -> Iterator[dict]:
    """Um registro por pacote, sob demanda."""
    for packet in packets:
        yield {"index": packet.index, "timestamp": packet.timestamp,
               "captured_length": packet.captured_len, "length": packet.original_len}


def host_records(flows: Iterable[FlowStats]) -> Iterator[dict]:
    """Totais por endereço; cada fluxo conta nas duas pontas."""
    for row in aggregate_flows(flows, "host"):
        yield {"address": row["key"], "connections": row["flows"], "packets": row["packets"],
               "bytes": row["bytes"], "retransmissions": row["retransmissions"],
               "resets": row["resets"], "first_seen": row["first_seen"],
               "last_seen": row["last_seen"]}


def interval_records(packets: Iterable[PcapPacket], *, linktype: int = 1,
                     bucket_seconds: int = 1) -> Iterator[dict]:
    """Frequência de eventos por janela; janelas sem pacotes não são criadas."""
    names = BUILTIN["traffic.interval/1"].fields
    for row in build_timeline(packets, linktype=linktype, bucket_seconds=bucket_seconds):
        yield {name: row[name] for name in names}


def jsonl_records(stream: BinaryIO) -> Iterator[dict]:
    """Um objeto JSON por linha, com tamanho de linha limitado.

    NaN e infinito são lidos para que a política ``on_invalid`` decida.
    """
    line_number = 0
    while True:
        line = stream.readline(MAX_LINE_BYTES + 1)
        if not line:
            return
        line_number += 1
        if len(line) > MAX_LINE_BYTES:
            raise PreprocessingError(f"linha {line_number}: maior que {MAX_LINE_BYTES} bytes")
        if not line.strip():
            continue
        try:
            record = strict_loads(line, allow_non_finite=True)
        except PreprocessingError as exc:
            raise PreprocessingError(f"linha {line_number}: {exc}") from None
        if not isinstance(record, dict):
            raise PreprocessingError(f"linha {line_number}: esperado um objeto")
        yield record
