"""Agrupamento de pacotes em fluxos e agregações.

Um fluxo reúne os pacotes de uma 5-tupla nos dois sentidos. Os contadores de
retransmissão e ordem vêm da remontagem TCP (``traffic.reassembly``), que trata
wraparound e janelas; não há heurística paralela aqui.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from ipaddress import ip_address
from typing import TYPE_CHECKING, Callable, Iterable

from traffic.decoders import decode_link_ip
from traffic.pcap import PcapPacket, packet_linktype
from traffic.segments import ACK, FIN, RST, SYN

if TYPE_CHECKING:
    from traffic.config import TimingSettings
    from traffic.reassembly import TcpStream

Endpoint = tuple[str, int]
_TRANSPORT = {6: "tcp", 17: "udp", 132: "sctp"}
_MAX_PERIODS = 100

SERVICES = {
    ("tcp", 20): "ftp-data", ("tcp", 21): "ftp", ("tcp", 22): "ssh", ("tcp", 23): "telnet",
    ("tcp", 25): "smtp", ("tcp", 53): "dns", ("udp", 53): "dns", ("udp", 67): "dhcp",
    ("udp", 68): "dhcp", ("tcp", 80): "http", ("tcp", 88): "kerberos", ("udp", 88): "kerberos",
    ("tcp", 110): "pop3", ("udp", 123): "ntp", ("tcp", 143): "imap", ("udp", 161): "snmp",
    ("tcp", 389): "ldap", ("tcp", 443): "https", ("udp", 443): "quic", ("tcp", 445): "smb",
    ("tcp", 465): "smtps", ("tcp", 587): "submission", ("tcp", 636): "ldaps",
    ("tcp", 853): "dns-over-tls", ("tcp", 993): "imaps", ("tcp", 995): "pop3s",
    ("tcp", 1883): "mqtt", ("tcp", 3306): "mysql", ("tcp", 3389): "rdp",
    ("tcp", 5432): "postgresql", ("udp", 5353): "mdns", ("udp", 5355): "llmnr",
    ("tcp", 6379): "redis", ("tcp", 8080): "http-alt",
}


@dataclass
class FlowStats:
    """Estado agregado de um fluxo de rede.

    ``src``/``dst`` seguem a ordem canônica dos endereços, que não indica quem
    iniciou; use ``initiator``. ``a`` é ``src`` e ``b`` é ``dst``.
    """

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
    initiator: Endpoint | None = None
    packets_a_to_b: int = 0
    packets_b_to_a: int = 0
    bytes_a_to_b: int = 0
    bytes_b_to_a: int = 0
    service: str | None = None
    application: str | None = None
    state: str | None = None
    sessions: int = 0
    handshake_seconds: float | None = None
    reconstruction: str | None = None  # complete | partial
    tcp_events: dict[str, int] = field(default_factory=dict)
    interval_max: float = 0.0
    idle_periods: list[dict] = field(default_factory=list)
    bursts: list[dict] = field(default_factory=list)
    _burst: list = field(default_factory=lambda: [0.0, 0], repr=False)

    @property
    def duration_seconds(self) -> float:
        if self.first_seen is None or self.last_seen is None:
            return 0.0
        return max(0.0, self.last_seen - self.first_seen)

    @property
    def interval_mean(self) -> float:
        return self.duration_seconds / (self.packet_count - 1) if self.packet_count > 1 else 0.0

    @property
    def key(self) -> str:
        return f"{self.protocol}:{self.src_ip}:{self.src_port}->{self.dst_ip}:{self.dst_port}"

    @property
    def responder(self) -> Endpoint | None:
        if self.initiator is None:
            return None
        source = (self.src_ip, self.src_port)
        return (self.dst_ip, self.dst_port) if self.initiator == source else source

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
            "initiator": None if self.initiator is None else "{}:{}".format(*self.initiator),
            "directions": {
                "a_to_b": {"packets": self.packets_a_to_b, "bytes": self.bytes_a_to_b},
                "b_to_a": {"packets": self.packets_b_to_a, "bytes": self.bytes_b_to_a},
            },
            "service": self.service,
            "application": self.application,
            "state": self.state,
            "sessions": self.sessions,
            "handshake_seconds": self.handshake_seconds,
            "reconstruction": self.reconstruction,
            "tcp_events": self.tcp_events,
            "timing": {"interval_mean": self.interval_mean, "interval_max": self.interval_max,
                       "idle_periods": self.idle_periods, "bursts": self.bursts},
        }


class FlowTable:
    """Tabela incremental de fluxos.

    ``max_flows`` limita a memória na captura contínua: ao excedê-lo, os fluxos
    menos recentes saem pela função ``on_evict``.
    """

    def __init__(self, *, timing: "TimingSettings | None" = None,
                 services: dict[str, str] | None = None, max_flows: int | None = None,
                 max_indexes: int | None = None,
                 on_evict: Callable[[FlowStats], None] | None = None) -> None:
        if timing is None:
            from traffic.config import TimingSettings
            timing = TimingSettings()
        self._timing = timing
        self._services = dict(SERVICES)
        for key, name in (services or {}).items():
            transport, _, port = key.partition("/")
            self._services[(transport, int(port))] = name
        self._max_flows = max_flows
        self._max_indexes = max_indexes
        self._on_evict = on_evict
        self._flows: dict[tuple, FlowStats] = {}
        self.evicted = 0

    def __len__(self) -> int:
        return len(self._flows)

    def add(self, protocol: str, source: Endpoint, target: Endpoint, index: int,
            timestamp: float, size: int, flags: int | None = None) -> FlowStats:
        forward = source <= target
        key = (protocol, source, target) if forward else (protocol, target, source)
        flow = self._flows.get(key)
        if flow is None:
            flow = self._flows[key] = FlowStats(protocol, *key[1], *key[2], initiator=source)
            flow.service = (self._services.get((protocol, target[1]))
                            or self._services.get((protocol, source[1])))
            flow._burst = [timestamp, 0]
        elif self._max_flows is not None:
            # Mantém a ordem de uso, para que saiam os menos recentes.
            self._flows[key] = self._flows.pop(key)
        if self._max_flows is not None and len(self._flows) > self._max_flows:
            old = self._flows.pop(next(iter(self._flows)))
            self.evicted += 1
            if self._on_evict is not None:
                self._on_evict(self._complete(old))
        if self._max_indexes is None or len(flow.packet_indexes) < self._max_indexes:
            flow.packet_indexes.append(index)
        flow.packet_count += 1
        flow.bytes_total += size
        if forward:
            flow.packets_a_to_b += 1
            flow.bytes_a_to_b += size
        else:
            flow.packets_b_to_a += 1
            flow.bytes_b_to_a += size
        self._time(flow, timestamp)
        if flags is not None:
            syn, ack = flags & SYN, flags & ACK
            if syn and not ack:
                # O SYN identifica o cliente mesmo quando não foi o primeiro pacote.
                flow.tcp_syn += 1
                flow.initiator = source
            elif syn:
                flow.tcp_synack += 1
                if not flow.tcp_syn:
                    flow.initiator = target
            elif ack:
                flow.tcp_ack += 1
            flow.tcp_fin += bool(flags & FIN)
            flow.tcp_rst += bool(flags & RST)
        return flow

    def _time(self, flow: FlowStats, timestamp: float) -> None:
        if flow.first_seen is None or flow.last_seen is None:
            flow.first_seen = flow.last_seen = timestamp
            flow._burst = [timestamp, 1]
            return
        gap = timestamp - flow.last_seen
        if gap < 0:  # captura fora de ordem temporal
            flow.first_seen = min(flow.first_seen, timestamp)
            return
        flow.interval_max = max(flow.interval_max, gap)
        if gap >= self._timing.idle_seconds > 0 and len(flow.idle_periods) < _MAX_PERIODS:
            flow.idle_periods.append({"start": flow.last_seen, "end": timestamp,
                                      "seconds": gap})
        if gap > self._timing.burst_gap_seconds:
            self._close_burst(flow)
            flow._burst = [timestamp, 0]
        flow._burst[1] += 1
        flow.last_seen = timestamp

    def _close_burst(self, flow: FlowStats) -> None:
        start, count = flow._burst
        if count >= max(self._timing.burst_min_packets, 2) and len(flow.bursts) < _MAX_PERIODS:
            end = flow.last_seen or start
            flow.bursts.append({"start": start, "end": end, "packets": count,
                                "seconds": end - start})
        flow._burst = [start, 0]

    def _complete(self, flow: FlowStats) -> FlowStats:
        self._close_burst(flow)
        if flow.protocol == "tcp":
            flow.incomplete_handshake = flow.tcp_syn > 0 and (
                flow.tcp_synack == 0 or flow.tcp_ack == 0)
        return flow

    def attach(self, stream: "TcpStream", application: str | None = None) -> None:
        """Acrescenta ao fluxo o que a remontagem descobriu sobre a conexão."""
        flow = self._flows.get(("tcp", *stream.endpoints))
        if flow is None:
            return
        flow.sessions += 1
        flow.state = stream.state
        flow.initiator = stream.client
        for kind, count in stream.event_counts().items():
            flow.tcp_events[kind] = flow.tcp_events.get(kind, 0) + count
            if kind.endswith("retransmission"):
                flow.retransmissions += count
            elif kind == "out_of_order":
                flow.out_of_order += count
        if application:
            flow.application = application
        if flow.handshake_seconds is None:
            flow.handshake_seconds = stream.handshake["rtt_seconds"]
        whole = stream.complete and flow.reconstruction in (None, "complete")
        flow.reconstruction = "complete" if whole else "partial"

    def finish(self) -> list[FlowStats]:
        """Fluxos por volume, em ordem estável para relatórios."""
        return sorted((self._complete(flow) for flow in self._flows.values()),
                      key=lambda item: (-item.packet_count, -item.bytes_total, item.key))


def build_flows(packets: Iterable[PcapPacket], *, linktype: int = 1) -> list[FlowStats]:
    """Agrupa pacotes TCP, UDP e SCTP em fluxos bidirecionais."""
    from traffic.reassembly import reassemble_tcp

    packets = list(packets)
    table = FlowTable()
    for packet in packets:
        try:
            ip = decode_link_ip(packet.data, packet_linktype(packet, linktype))
        except ValueError:
            continue
        if ip is None or ip.protocol not in _TRANSPORT or not ip.has_transport_header:
            continue
        body = ip.payload
        if len(body) < (20 if ip.protocol == 6 else 8):
            continue
        table.add(_TRANSPORT[ip.protocol], (ip.src_ip, body[0] << 8 | body[1]),
                  (ip.dst_ip, body[2] << 8 | body[3]), packet.index, packet.timestamp,
                  packet.original_len, body[13] if ip.protocol == 6 else None)
    for stream in reassemble_tcp(packets, linktype=linktype).streams:
        table.attach(stream)
    return table.finish()


# -- agregações ---------------------------------------------------------------


def _scope(address: str) -> str:
    try:
        value = ip_address(address)
    except ValueError:
        return "external"
    if value.is_multicast:
        return "multicast"
    return "internal" if value.is_private or value.is_link_local else "external"


def _direction(flow: FlowStats) -> str:
    source = flow.initiator or (flow.src_ip, flow.src_port)
    target = flow.responder or (flow.dst_ip, flow.dst_port)
    first, second = _scope(source[0]), _scope(target[0])
    if second == "multicast":
        return "multicast"
    return {("internal", "internal"): "internal", ("internal", "external"): "outbound",
            ("external", "internal"): "inbound"}.get((first, second), "transit")


GROUPINGS = ("host", "port", "protocol", "service", "application", "direction", "interval")


def aggregate_flows(flows: Iterable[FlowStats], by: str, *, interval: int = 60) -> list[dict]:
    """Soma fluxos por critério.

    ``host`` conta cada fluxo nos dois extremos. ``direction`` supõe que
    endereços privados são internos. ``interval`` usa o início do fluxo.
    """
    if by not in GROUPINGS:
        raise ValueError(f"agrupamento inválido: {by!r}")
    if interval < 1:
        raise ValueError("intervalo deve ser positivo")
    groups: dict[object, dict] = {}
    for flow in flows:
        responder = flow.responder or (flow.dst_ip, flow.dst_port)
        keys: list
        if by == "host":
            keys = sorted({flow.src_ip, flow.dst_ip})
        elif by == "port":
            keys = [f"{flow.protocol}/{responder[1]}"]
        elif by == "protocol":
            keys = [flow.protocol]
        elif by == "service":
            keys = [flow.service or f"{flow.protocol}/{responder[1]}"]
        elif by == "application":
            keys = [flow.application or "unknown"]
        elif by == "direction":
            keys = [_direction(flow)]
        else:
            start = int(flow.first_seen or 0)
            keys = [start - start % interval]
        for key in keys:
            row = groups.setdefault(key, {
                "key": key, "flows": 0, "packets": 0, "bytes": 0, "retransmissions": 0,
                "resets": 0, "first_seen": flow.first_seen, "last_seen": flow.last_seen})
            row["flows"] += 1
            row["packets"] += flow.packet_count
            row["bytes"] += flow.bytes_total
            row["retransmissions"] += flow.retransmissions
            row["resets"] += flow.tcp_rst
            row["first_seen"] = min(row["first_seen"] or 0, flow.first_seen or 0)
            row["last_seen"] = max(row["last_seen"] or 0, flow.last_seen or 0)
    if by == "interval":
        return [groups[key] for key in sorted(groups)]  # type: ignore[type-var]
    return sorted(groups.values(), key=lambda row: (-row["bytes"], str(row["key"])))
