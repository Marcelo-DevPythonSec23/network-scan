"""Filtros de captura e exibição de tráfego de rede.

Filtros permitem selecionar pacotes por endereço, porta, protocolo e
outros critérios, sem modificar os dados originais.
"""

from __future__ import annotations

from dataclasses import dataclass

from traffic.decoders import decode_dns, decode_ethernet, decode_http, decode_ipv4, decode_tcp, decode_udp
from traffic.pcap import PcapPacket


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


def _decode_view(packet: PcapPacket, linktype: int = 1) -> PacketView:
    """Decodifica campos necessários para filtragem sem alterar o pacote."""
    try:
        if linktype == 1:
            eth = decode_ethernet(packet.data)
            if not eth.is_ipv4:
                return PacketView(packet=packet)
            ip = decode_ipv4(eth.payload)
        elif linktype == 101:
            ip = decode_ipv4(packet.data)
        else:
            return PacketView(packet=packet)
    except Exception:
        return PacketView(packet=packet)

    src_ip = ip.src_ip
    dst_ip = ip.dst_ip
    transport = None
    src_port = None
    dst_port = None
    is_dns = False
    is_http = False

    try:
        if ip.is_tcp:
            transport = "tcp"
            tcp = decode_tcp(ip.payload)
            src_port = tcp.src_port
            dst_port = tcp.dst_port
            if tcp.payload:
                # Heurística conservadora: só marca HTTP quando parse parece HTTP.
                try:
                    http = decode_http(tcp.payload)
                    if http.method or http.status_code:
                        is_http = True
                except Exception:
                    pass
        elif ip.is_udp:
            transport = "udp"
            udp = decode_udp(ip.payload)
            src_port = udp.src_port
            dst_port = udp.dst_port
            if udp.payload and (udp.src_port == 53 or udp.dst_port == 53):
                try:
                    decode_dns(udp.payload)
                    is_dns = True
                except Exception:
                    pass
    except Exception:
        pass

    return PacketView(
        packet=packet,
        src_ip=src_ip,
        dst_ip=dst_ip,
        ip_protocol=ip.protocol,
        src_port=src_port,
        dst_port=dst_port,
        transport=transport,
        is_dns=is_dns,
        is_http=is_http,
    )


def _get_ipv4(packet: PcapPacket):
    """Compatibilidade: tenta decodificar IPv4 de um pacote PCAP."""
    try:
        eth = decode_ethernet(packet.data)
        if eth.is_ipv4:
            return decode_ipv4(eth.payload)
    except Exception:
        pass
    return None


def filter_by_host(packets, host: str, *, linktype: int = 1):
    """Retorna pacotes envolvendo o host especificado (origem ou destino)."""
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


def filter_by_protocol(packets, protocol: str, *, linktype: int = 1):
    """Retorna pacotes pelo protocolo (tcp, udp, dns, http, tls)."""
    wanted = protocol.lower()
    result = []
    for pkt in packets:
        view = _decode_view(pkt, linktype=linktype)
        if wanted == "tcp" and view.transport == "tcp":
            result.append(pkt)
        elif wanted == "udp" and view.transport == "udp":
            result.append(pkt)
        elif wanted == "dns" and view.is_dns:
            result.append(pkt)
        elif wanted == "http" and view.is_http:
            result.append(pkt)
        elif wanted == "tls":
            if view.transport == "tcp" and (view.src_port == 443 or view.dst_port == 443):
                result.append(pkt)
            elif view.transport == "tcp":
                try:
                    data = pkt.data
                    payload = data[-0:]  # keep type
                    # try to detect tls record by scanning packet bytes
                    payload = data
                    if len(payload) >= 3 and payload[0] in {20,21,22,23} and payload[1] == 0x03:
                        result.append(pkt)
                except Exception:
                    pass
    return result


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
    host=IP port=80 proto=tcp|udp|dns|http|tls contains=texto tcp udp dns http tls
    """
    result: dict[str, str | int | None] = {"host": None, "port": None, "protocol": None, "contains": None}
    if not expression:
        return result
    for raw in expression.replace(",", " ").split():
        token = raw.strip()
        if not token:
            continue
        lower = token.lower()
        if lower in {"tcp", "udp", "dns", "http", "tls"}:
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
        elif key in {"proto", "protocol"} and value.lower() in {"tcp", "udp", "dns", "http", "tls"}:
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
    filtered = list(packets)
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


def summarize_packets(packets, *, linktype: int = 1) -> dict:
    """Produz estatísticas resumidas de uma lista de pacotes."""
    total = len(packets)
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
