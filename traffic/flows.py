"""Agrupamento de pacotes em fluxos de rede.

Reconstrói fluxos TCP/UDP de forma passiva a partir de pacotes capturados.
Não realiza reassembly completo de aplicação; fornece rastreabilidade para
os pacotes originais e indicadores úteis para debugging.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from traffic.decoders import decode_ethernet, decode_ipv4, decode_tcp, decode_udp
from traffic.pcap import PcapPacket


@dataclass
class FlowStats:
    """Estado agregado de um fluxo de rede."""

    protocol: str
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    packet_indexes: list[int] = field(default_factory=list)
    packet_count: int = 0
    bytes_total: int = 0
    first_seen: float | None = None
    last_seen: float | None = None
    tcp_syn: int = 0
    tcp_synack: int = 0
    tcp_ack: int = 0
    tcp_fin: int = 0
    tcp_rst: int = 0
    retransmissions: int = 0
    out_of_order: int = 0
    incomplete_handshake: bool = False

    @property
    def duration_seconds(self) -> float:
        if self.first_seen is None or self.last_seen is None:
            return 0.0
        return max(0.0, self.last_seen - self.first_seen)

    @property
    def key(self) -> str:
        return f"{self.protocol}:{self.src_ip}:{self.src_port}->{self.dst_ip}:{self.dst_port}"

    def to_dict(self) -> dict:
        return {
            "key": self.key,
            "protocol": self.protocol,
            "src_ip": self.src_ip,
            "src_port": self.src_port,
            "dst_ip": self.dst_ip,
            "dst_port": self.dst_port,
            "packet_count": self.packet_count,
            "bytes_total": self.bytes_total,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "duration_seconds": self.duration_seconds,
            "tcp_syn": self.tcp_syn,
            "tcp_synack": self.tcp_synack,
            "tcp_ack": self.tcp_ack,
            "tcp_fin": self.tcp_fin,
            "tcp_rst": self.tcp_rst,
            "retransmissions": self.retransmissions,
            "out_of_order": self.out_of_order,
            "incomplete_handshake": self.incomplete_handshake,
            "packet_indexes": list(self.packet_indexes),
        }


def _direction_key(protocol: str, src_ip: str, src_port: int, dst_ip: str, dst_port: int) -> tuple:
    return (protocol, src_ip, src_port, dst_ip, dst_port)


def _canonical_key(protocol: str, src_ip: str, src_port: int, dst_ip: str, dst_port: int) -> tuple:
    a = (src_ip, src_port)
    b = (dst_ip, dst_port)
    if a <= b:
        return (protocol, src_ip, src_port, dst_ip, dst_port)
    return (protocol, dst_ip, dst_port, src_ip, src_port)


def build_flows(packets: list[PcapPacket], *, linktype: int = 1) -> list[FlowStats]:
    """Agrupa pacotes em fluxos bidirecionais normalizados."""
    flows: dict[tuple, FlowStats] = {}
    tcp_seen: dict[tuple, set[tuple[int, int, int]]] = {}
    tcp_max_seq: dict[tuple, int] = {}

    for pkt in packets:
        try:
            if linktype == 1:
                eth = decode_ethernet(pkt.data)
                if not eth.is_ipv4:
                    continue
                ip = decode_ipv4(eth.payload)
            elif linktype == 101:
                ip = decode_ipv4(pkt.data)
            else:
                continue
        except Exception:
            continue

        protocol = None
        src_port = 0
        dst_port = 0
        tcp_flags = None
        tcp_seq = None
        tcp_payload_len = 0
        if ip.is_tcp:
            try:
                tcp = decode_tcp(ip.payload)
            except Exception:
                continue
            protocol = "tcp"
            src_port = tcp.src_port
            dst_port = tcp.dst_port
            tcp_flags = tcp
            tcp_seq = tcp.seq
            tcp_payload_len = len(tcp.payload)
        elif ip.is_udp:
            try:
                udp = decode_udp(ip.payload)
            except Exception:
                continue
            protocol = "udp"
            src_port = udp.src_port
            dst_port = udp.dst_port
        else:
            continue

        canonical = _canonical_key(protocol, ip.src_ip, src_port, ip.dst_ip, dst_port)
        if canonical not in flows:
            # Usa a primeira direção observada como direção "A" do fluxo.
            flows[canonical] = FlowStats(
                protocol=protocol,
                src_ip=canonical[1],
                src_port=canonical[2],
                dst_ip=canonical[3],
                dst_port=canonical[4],
            )
        flow = flows[canonical]
        flow.packet_indexes.append(pkt.index)
        flow.packet_count += 1
        flow.bytes_total += pkt.original_len
        if flow.first_seen is None or pkt.timestamp < flow.first_seen:
            flow.first_seen = pkt.timestamp
        if flow.last_seen is None or pkt.timestamp > flow.last_seen:
            flow.last_seen = pkt.timestamp

        if tcp_flags is not None:
            if tcp_flags.is_syn and not tcp_flags.is_ack:
                flow.tcp_syn += 1
            if tcp_flags.is_syn and tcp_flags.is_ack:
                flow.tcp_synack += 1
            if tcp_flags.is_ack and not tcp_flags.is_syn:
                flow.tcp_ack += 1
            if tcp_flags.is_fin:
                flow.tcp_fin += 1
            if tcp_flags.is_rst:
                flow.tcp_rst += 1

            direction = _direction_key(protocol, ip.src_ip, src_port, ip.dst_ip, dst_port)
            seen = tcp_seen.setdefault(direction, set())
            retrans_key = (tcp_seq or 0, tcp_payload_len, int(tcp_flags.flags))
            if retrans_key in seen and (tcp_payload_len > 0 or tcp_flags.is_syn or tcp_flags.is_fin):
                flow.retransmissions += 1
            else:
                seen.add(retrans_key)
                prev_max = tcp_max_seq.get(direction)
                if prev_max is not None and tcp_seq is not None and tcp_seq < prev_max:
                    # Heurística simples; não diferencia wraparound raro.
                    flow.out_of_order += 1
                if tcp_seq is not None:
                    tcp_max_seq[direction] = max(prev_max or tcp_seq, tcp_seq)

    for flow in flows.values():
        if flow.protocol == "tcp":
            flow.incomplete_handshake = flow.tcp_syn > 0 and (flow.tcp_synack == 0 or flow.tcp_ack == 0)

    # Ordena por volume/recência para relatórios estáveis.
    return sorted(
        flows.values(),
        key=lambda item: (-item.packet_count, -(item.bytes_total), item.key),
    )
