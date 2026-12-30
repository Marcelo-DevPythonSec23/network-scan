"""Filtros de captura e exibição de tráfego de rede.

Filtros permitem selecionar pacotes por endereço, porta, protocolo e
outros critérios, sem modificar os dados originais.
"""

from __future__ import annotations

from traffic.pcap import PcapPacket
from traffic.decoders import decode_ethernet, decode_ipv4, decode_tcp, decode_udp


def _get_ipv4(packet: PcapPacket):
    """Tenta decodificar IPv4 de um pacote PCAP."""
    try:
        eth = decode_ethernet(packet.data)
        if eth.is_ipv4:
            return decode_ipv4(eth.payload)
    except Exception:
        pass
    return None


def filter_by_host(packets, host: str):
    """Retorna pacotes envolvendo o host especificado (origem ou destino)."""
    result = []
    for pkt in packets:
        ip = _get_ipv4(pkt)
        if ip and (ip.src_ip == host or ip.dst_ip == host):
            result.append(pkt)
    return result


def filter_by_port(packets, port: int):
    """Retorna pacotes TCP/UDP envolvendo a porta especificada."""
    result = []
    for pkt in packets:
        ip = _get_ipv4(pkt)
        if not ip:
            continue
        try:
            if ip.is_tcp:
                tcp = decode_tcp(ip.payload)
                if tcp.src_port == port or tcp.dst_port == port:
                    result.append(pkt)
            elif ip.is_udp:
                udp = decode_udp(ip.payload)
                if udp.src_port == port or udp.dst_port == port:
                    result.append(pkt)
        except Exception:
            continue
    return result


def filter_by_protocol(packets, protocol: str):
    """Retorna pacotes pelo protocolo (tcp, udp, dns, http)."""
    result = []
    for pkt in packets:
        ip = _get_ipv4(pkt)
        if not ip:
            continue
        try:
            if protocol == "tcp" and ip.is_tcp:
                result.append(pkt)
            elif protocol == "udp" and ip.is_udp:
                result.append(pkt)
        except Exception:
            continue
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


def summarize_packets(packets) -> dict:
    """Produz estatísticas resumidas de uma lista de pacotes."""
    total = len(packets)
    tcp = udp = other = 0
    bytes_total = 0
    hosts: set[str] = set()
    ports: set[int] = set()

    for pkt in packets:
        bytes_total += pkt.original_len
        ip = _get_ipv4(pkt)
        if ip:
            hosts.add(ip.src_ip)
            hosts.add(ip.dst_ip)
            try:
                if ip.is_tcp:
                    tcp += 1
                    tcp_seg = decode_tcp(ip.payload)
                    ports.add(tcp_seg.src_port)
                    ports.add(tcp_seg.dst_port)
                elif ip.is_udp:
                    udp += 1
                    udp_dg = decode_udp(ip.payload)
                    ports.add(udp_dg.src_port)
                    ports.add(udp_dg.dst_port)
                else:
                    other += 1
            except Exception:
                other += 1

    return {
        "total_packets": total,
        "tcp": tcp,
        "udp": udp,
        "other": other,
        "total_bytes": bytes_total,
        "unique_hosts": len(hosts),
        "unique_ports": len(ports),
        "hosts": sorted(hosts),
        "ports": sorted(ports),
    }
