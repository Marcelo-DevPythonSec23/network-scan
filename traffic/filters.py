"""Filtros de captura e exibição de tráfego de rede.

Filtros permitem selecionar pacotes por endereço, porta, protocolo e
outros critérios, sem modificar os dados originais.
"""

from __future__ import annotations

from dataclasses import dataclass
from ipaddress import ip_address
from typing import Iterator

from traffic.decoders import (
    decode_dns, decode_link_ip, decode_tcp, decode_udp, locate_network_layer,
)
from traffic.pcap import PcapPacket, packet_linktype


HTTP_STARTS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ",
               b"CONNECT ", b"TRACE ", b"HTTP/1.")


@dataclass(frozen=True)
class PacketView:
    """Visão decodificada mínima usada por filtros e análises."""

    packet: PcapPacket
    src_ip: str | None = None
    dst_ip: str | None = None
    ip_protocol: int | None = None
    src_port: int | None = None
    dst_port: int | None = None
    transport: str | None = None
    is_dns: bool = False
    is_http: bool = False
    is_tls: bool = False
    ip_version: int | None = None
    is_arp: bool = False


_TRANSPORTS = {1: "icmp", 6: "tcp", 17: "udp", 58: "icmpv6", 132: "sctp"}
PROTOCOLS = ("tcp", "udp", "sctp", "icmp", "icmpv6", "arp", "ipv4", "ipv6", "dns", "http", "tls")


def _decode_view(packet: PcapPacket, linktype: int = 1) -> PacketView:
    """Decodifica campos necessários para filtragem sem alterar o pacote."""
    link = packet_linktype(packet, linktype)
    try:
        ip = decode_link_ip(packet.data, link)
    except ValueError:
        return PacketView(packet=packet)
    if ip is None:
        located = locate_network_layer(packet.data, link)
        return PacketView(packet=packet, is_arp=located is not None and located[0] == 0x0806)

    transport = _TRANSPORTS.get(ip.protocol)
    src_port = dst_port = None
    is_dns = is_http = is_tls = False
    if ip.has_transport_header:
        try:
            if transport == "tcp":
                tcp = decode_tcp(ip.payload)
                src_port, dst_port = tcp.src_port, tcp.dst_port
                is_http = tcp.payload.startswith(HTTP_STARTS)
                is_tls = (443 in (src_port, dst_port) or
                          len(tcp.payload) >= 5 and 20 <= tcp.payload[0] <= 23
                          and tcp.payload[1] == 3 and tcp.payload[2] <= 4)
                is_dns = 53 in (src_port, dst_port) and bool(tcp.payload)
            elif transport == "udp":
                udp = decode_udp(ip.payload)
                src_port, dst_port = udp.src_port, udp.dst_port
                if 53 in (src_port, dst_port) and udp.payload:
                    decode_dns(udp.payload)
                    is_dns = True
            elif transport == "sctp" and len(ip.payload) >= 4:
                src_port = int.from_bytes(ip.payload[:2], "big")
                dst_port = int.from_bytes(ip.payload[2:4], "big")
        except (ValueError, IndexError):
            pass  # o que já foi lido continua válido
    return PacketView(packet, ip.src_ip, ip.dst_ip, ip.protocol, src_port, dst_port, transport,
                      is_dns, is_http, is_tls, ip.version)


def canonical_host(host: str) -> str:
    """Normaliza o endereço: ``FE80::0001`` e ``fe80::1`` são o mesmo host."""
    try:
        return str(ip_address(host))
    except ValueError:
        return host


def filter_by_host(packets, host: str, *, linktype: int = 1):
    """Retorna pacotes envolvendo o host especificado (origem ou destino)."""
    host = canonical_host(host)
    result = []
    for pkt in packets:
        view = _decode_view(pkt, linktype=linktype)
        if host in (view.src_ip, view.dst_ip):
            result.append(pkt)
    return result


def filter_by_port(packets, port: int, *, linktype: int = 1):
    """Retorna pacotes TCP/UDP envolvendo a porta especificada."""
    result = []
    for pkt in packets:
        view = _decode_view(pkt, linktype=linktype)
        if port in (view.src_port, view.dst_port):
            result.append(pkt)
    return result


def _has_protocol(view: PacketView, wanted: str) -> bool:
    if wanted in ("dns", "http", "tls", "arp"):
        return bool(getattr(view, f"is_{wanted}"))
    if wanted in ("ipv4", "ipv6"):
        return view.ip_version == int(wanted[-1])
    return view.transport == wanted


def filter_by_protocol(packets, protocol: str, *, linktype: int = 1):
    """Retorna pacotes pelo protocolo (ver ``PROTOCOLS``).

    A decisão é por pacote: ``http`` seleciona os que iniciam mensagens. Para a
    conexão inteira use ``traffic follow`` ou ``traffic app``.
    """
    wanted = protocol.lower()
    if wanted not in PROTOCOLS:
        return []
    return [pkt for pkt in packets if _has_protocol(_decode_view(pkt, linktype=linktype), wanted)]


def filter_by_timestamp(packets, since: float | None = None, until: float | None = None):
    """Retorna pacotes dentro do intervalo de tempo."""
    result = []
    for pkt in packets:
        ts = pkt.timestamp
        if since is not None and ts < since:
            continue
        if until is not None and ts > until:
            continue
        result.append(pkt)
    return result


def filter_by_contains(packets, needle: str):
    """Filtra pacotes cujo payload bruto contém o texto (case-insensitive)."""
    if not needle:
        return list(packets)
    needle_lower = needle.lower().encode('utf-8', errors='ignore')
    needle_text = needle.lower()
    result = []
    for pkt in packets:
        data = getattr(pkt, 'data', b'') or b''
        if needle_lower and needle_lower in data.lower():
            result.append(pkt)
            continue
        try:
            text = data.decode('latin-1', errors='ignore').lower()
        except Exception:
            text = ''
        if needle_text in text:
            result.append(pkt)
    return result


def parse_filter_expression(expression: str | None) -> dict[str, str | int | None]:
    """Parseia expressao simples de filtro (sem eval).

    Sintaxe suportada (tokens separados por espaco): 
    host=IP port=80 proto=PROTOCOLO contains=texto, ou o nome do protocolo sozinho
    """
    result: dict[str, str | int | None] = {"host": None, "port": None, "protocol": None, "contains": None}
    if not expression:
        return result
    for raw in expression.replace(",", " ").split():
        token = raw.strip()
        if not token:
            continue
        lower = token.lower()
        if lower in set(PROTOCOLS):
            result["protocol"] = lower
            continue
        if "=" not in token:
            continue
        key, value = token.split("=", 1)
        key = key.strip().lower()
        value = value.strip()
        if key in {"host", "ip", "src", "dst"} and value:
            result["host"] = value
        elif key in {"port"} and value:
            result["port"] = int(value)
        elif key in {"proto", "protocol"} and value.lower() in set(PROTOCOLS):
            result["protocol"] = value.lower()
        elif key in {"contains", "text"} and value:
            result["contains"] = value
    return result


def apply_filters(
    packets,
    *,
    host: str | None = None,
    port: int | None = None,
    protocol: str | None = None,
    contains: str | None = None,
    filter_expr: str | None = None,
    since: float | None = None,
    until: float | None = None,
    linktype: int = 1,
):
    """Aplica filtros combinados preservando a ordem original."""
    parsed = parse_filter_expression(filter_expr)
    if host is None and isinstance(parsed.get("host"), str):
        host = str(parsed.get("host"))
    if port is None and isinstance(parsed.get("port"), int):
        port = int(parsed["port"])  # type: ignore[arg-type]
    if protocol is None and isinstance(parsed.get("protocol"), str):
        protocol = str(parsed.get("protocol"))
    if contains is None and isinstance(parsed.get("contains"), str):
        contains = str(parsed.get("contains"))
    filtered = packets if isinstance(packets, list) else list(packets)
    if host:
        filtered = filter_by_host(filtered, host, linktype=linktype)
    if port is not None:
        filtered = filter_by_port(filtered, int(port), linktype=linktype)
    if protocol:
        filtered = filter_by_protocol(filtered, protocol, linktype=linktype)
    if contains:
        filtered = filter_by_contains(filtered, contains)
    if since is not None or until is not None:
        filtered = filter_by_timestamp(filtered, since=since, until=until)
    return filtered


def iter_filtered(packets, *, linktype: int = 1, **criteria) -> Iterator[PcapPacket]:
    """Versão sob demanda de :func:`apply_filters`, para capturas grandes."""
    for packet in packets:
        if apply_filters([packet], linktype=linktype, **criteria):
            yield packet


def summarize_packets(packets, *, linktype: int = 1) -> dict:
    """Produz estatísticas resumidas; aceita qualquer iterável de pacotes."""
    total = 0
    protocols: dict[str, int] = {}
    tcp = udp = other = 0
    bytes_total = 0
    hosts: set[str] = set()
    ports: set[int] = set()
    src_counter: dict[str, int] = {}
    dst_counter: dict[str, int] = {}
    port_counter: dict[int, int] = {}
    dns = 0
    http = 0
    first_ts = None
    last_ts = None

    for pkt in packets:
        total += 1
        bytes_total += pkt.original_len
        ts = getattr(pkt, "timestamp", None)
        if ts is not None:
            if first_ts is None or ts < first_ts:
                first_ts = ts
            if last_ts is None or ts > last_ts:
                last_ts = ts
        view = _decode_view(pkt, linktype=linktype)
        if view.src_ip:
            hosts.add(view.src_ip)
            src_counter[view.src_ip] = src_counter.get(view.src_ip, 0) + 1
        if view.dst_ip:
            hosts.add(view.dst_ip)
            dst_counter[view.dst_ip] = dst_counter.get(view.dst_ip, 0) + 1
        if view.src_port is not None:
            ports.add(view.src_port)
            port_counter[view.src_port] = port_counter.get(view.src_port, 0) + 1
        if view.dst_port is not None:
            ports.add(view.dst_port)
            port_counter[view.dst_port] = port_counter.get(view.dst_port, 0) + 1
        if view.transport == "tcp":
            tcp += 1
        elif view.transport == "udp":
            udp += 1
        else:
            other += 1
        if view.is_dns:
            dns += 1
        if view.is_http:
            http += 1
        for name in PROTOCOLS:
            if _has_protocol(view, name):
                protocols[name] = protocols.get(name, 0) + 1

    def _top(counter: dict, limit: int = 10):
        return [{"key": k, "count": v} for k, v in sorted(counter.items(), key=lambda item: (-item[1], str(item[0])))[:limit]]

    duration = (last_ts - first_ts) if first_ts is not None and last_ts is not None else 0.0
    return {
        "total_packets": total,
        "tcp": tcp,
        "udp": udp,
        "other": other,
        "dns": dns,
        "http": http,
        "protocols": protocols,
        "total_bytes": bytes_total,
        "unique_hosts": len(hosts),
        "unique_ports": len(ports),
        "hosts": sorted(hosts),
        "ports": sorted(ports),
        "top_sources": _top(src_counter),
        "top_destinations": _top(dst_counter),
        "top_ports": _top(port_counter),
        "first_seen": first_ts,
        "last_seen": last_ts,
        "duration_seconds": max(0.0, duration),
    }
