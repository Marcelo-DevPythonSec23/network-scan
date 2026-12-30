"""Análises de debugging e anomalias para tráfego capturado.

As conclusões são baseadas em evidências observáveis nos pacotes/fluxos.
Quando algo é heurístico, o resultado deve ser tratado como indicador, não
como prova de incidente.
"""

from __future__ import annotations

from dataclasses import dataclass

from traffic.decoders import decode_dns, decode_ethernet, decode_http, decode_ipv4, decode_tcp, decode_udp
from traffic.flows import build_flows
from traffic.pcap import PcapPacket


@dataclass(frozen=True)
class TrafficFinding:
    """Achado de debugging/anomalia com evidência rastreável."""

    severity: str  # info|low|medium|high
    category: str
    title: str
    description: str
    evidence: dict

    def to_dict(self) -> dict:
        return {
            "severity": self.severity,
            "category": self.category,
            "title": self.title,
            "description": self.description,
            "evidence": self.evidence,
        }


def _decode_packet_layers(packet: PcapPacket, *, linktype: int = 1):
    if linktype == 1:
        eth = decode_ethernet(packet.data)
        if not eth.is_ipv4:
            return None, None, None, None, None
        ip = decode_ipv4(eth.payload)
    elif linktype == 101:
        ip = decode_ipv4(packet.data)
    else:
        return None, None, None, None, None

    tcp = udp = dns = http = None
    if ip.is_tcp:
        tcp = decode_tcp(ip.payload)
        if tcp.payload:
            try:
                parsed_http = decode_http(tcp.payload)
                if parsed_http.method or parsed_http.status_code:
                    http = parsed_http
            except Exception:
                http = None
    elif ip.is_udp:
        udp = decode_udp(ip.payload)
        if udp.payload and (udp.src_port == 53 or udp.dst_port == 53):
            try:
                dns = decode_dns(udp.payload)
            except Exception:
                dns = None
    return ip, tcp, udp, dns, http


def analyze_packets(packets: list[PcapPacket], *, linktype: int = 1) -> dict:
    """Gera diagnóstico de debugging e indicadores de anomalia."""
    findings: list[TrafficFinding] = []
    flows = build_flows(packets, linktype=linktype)

    for flow in flows:
        if flow.protocol == "tcp" and flow.incomplete_handshake:
            findings.append(
                TrafficFinding(
                    severity="medium",
                    category="tcp",
                    title="Handshake TCP incompleto",
                    description=(
                        "Foi observado SYN sem confirmação completa (SYN-ACK/ACK). "
                        "Pode indicar porta filtrada, serviço indisponível, perda de pacotes "
                        "ou captura parcial."
                    ),
                    evidence={
                        "flow": flow.key,
                        "syn": flow.tcp_syn,
                        "synack": flow.tcp_synack,
                        "ack": flow.tcp_ack,
                        "packet_indexes": flow.packet_indexes[:20],
                    },
                )
            )
        if flow.tcp_rst > 0:
            findings.append(
                TrafficFinding(
                    severity="low",
                    category="tcp",
                    title="Conexão TCP com RST",
                    description=(
                        "Foram observados pacotes RST no fluxo. Isso pode ser normal em alguns "
                        "serviços, mas também pode indicar recusa/encerramento abrupto."
                    ),
                    evidence={
                        "flow": flow.key,
                        "rst_count": flow.tcp_rst,
                        "packet_indexes": flow.packet_indexes[:20],
                    },
                )
            )
        if flow.retransmissions > 0:
            severity = "medium" if flow.retransmissions >= 3 else "low"
            findings.append(
                TrafficFinding(
                    severity=severity,
                    category="performance",
                    title="Retransmissões TCP observadas",
                    description=(
                        "Pacotes TCP repetidos foram detectados por heurística simples "
                        "(seq/payload/flags). Pode indicar perda, congestionamento ou captura duplicada."
                    ),
                    evidence={
                        "flow": flow.key,
                        "retransmissions": flow.retransmissions,
                        "packet_count": flow.packet_count,
                        "packet_indexes": flow.packet_indexes[:20],
                    },
                )
            )
        if flow.out_of_order > 0:
            findings.append(
                TrafficFinding(
                    severity="info",
                    category="performance",
                    title="Possível fora de ordem TCP",
                    description=(
                        "Sequências TCP menores que o máximo observado foram detectadas. "
                        "Heurística sensível a wraparound/captura parcial; usar como indicador."
                    ),
                    evidence={
                        "flow": flow.key,
                        "out_of_order": flow.out_of_order,
                        "packet_indexes": flow.packet_indexes[:20],
                    },
                )
            )

    # DNS/HTTP evidências por pacote.
    dns_queries = 0
    dns_responses = 0
    http_errors = 0
    for pkt in packets:
        try:
            ip, _tcp, _udp, dns, http = _decode_packet_layers(pkt, linktype=linktype)
        except Exception:
            continue
        if ip is None:
            continue
        if dns is not None:
            is_response = bool(dns.flags & 0x8000)
            if is_response:
                dns_responses += 1
            else:
                dns_queries += 1
        if http is not None and http.status_code is not None and http.status_code >= 400:
            http_errors += 1
            findings.append(
                TrafficFinding(
                    severity="low" if http.status_code < 500 else "medium",
                    category="http",
                    title=f"Resposta HTTP {http.status_code}",
                    description="Foi observada resposta HTTP com código de erro.",
                    evidence={
                        "packet_index": pkt.index,
                        "src": ip.src_ip,
                        "dst": ip.dst_ip,
                        "status_code": http.status_code,
                        "reason": http.reason,
                        "path": http.path,
                    },
                )
            )

    if dns_queries > 0 and dns_responses == 0:
        findings.append(
            TrafficFinding(
                severity="medium",
                category="dns",
                title="Consultas DNS sem respostas observadas",
                description=(
                    "Há consultas DNS na captura, mas nenhuma resposta DNS foi observada. "
                    "Pode indicar bloqueio, perda, captura incompleta ou filtro aplicado."
                ),
                evidence={"dns_queries": dns_queries, "dns_responses": dns_responses},
            )
        )

    findings_sorted = sorted(
        findings,
        key=lambda item: (
            {"high": 0, "medium": 1, "low": 2, "info": 3}.get(item.severity, 9),
            item.category,
            item.title,
        ),
    )
    return {
        "flow_count": len(flows),
        "flows": [flow.to_dict() for flow in flows],
        "findings": [finding.to_dict() for finding in findings_sorted],
        "summary": {
            "dns_queries": dns_queries,
            "dns_responses": dns_responses,
            "http_error_responses": http_errors,
            "retransmission_flows": sum(1 for flow in flows if flow.retransmissions > 0),
            "incomplete_tcp_handshakes": sum(1 for flow in flows if flow.incomplete_handshake),
            "reset_flows": sum(1 for flow in flows if flow.tcp_rst > 0),
        },
    }
