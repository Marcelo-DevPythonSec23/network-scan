"""Análise de tráfego: um único motor incremental para arquivo e captura contínua.

``TrafficAnalyzer`` recebe pacotes um a um, remonta conexões, extrai mensagens de
aplicação, correlaciona transações e aplica as regras de diagnóstico. As
conclusões são indicadores com evidência, não prova de incidente.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Iterable

from traffic.config import TrafficConfig
from traffic.diagnostics import Diagnostics, Finding
from traffic.dissect import ApplicationData, DissectionEngine
from traffic.filters import PROTOCOLS, _decode_view, _has_protocol
from traffic.flows import FlowStats, FlowTable
from traffic.pcap import PcapPacket
from traffic.reassembly import TcpReassembler, TcpStream
from traffic.segments import ExtractionStats, IpDefragmenter, extract_segment
from traffic.timing import timing_report
from traffic.transactions import (
    DnsTracker, DnsTransaction, HttpTransaction, TlsSession, build_tls_session, pair_http,
)


def build_timeline(packets: Iterable[PcapPacket], *, linktype: int = 1, bucket_seconds: int = 1) -> list[dict]:
    """Agrupa pacotes por janela temporal; aceita leitura sob demanda."""
    if bucket_seconds <= 0:
        bucket_seconds = 1
    buckets: dict[int, dict] = {}
    for pkt in packets:
        ts = int(getattr(pkt, 'timestamp', 0.0))
        bucket = ts - (ts % bucket_seconds)
        entry = buckets.setdefault(bucket, {
            'bucket_start': bucket,
            'bucket_seconds': bucket_seconds,
            'packets': 0,
            'bytes': 0,
            'tcp': 0,
            'udp': 0,
            'dns': 0,
            'http': 0,
        })
        entry['packets'] += 1
        entry['bytes'] += getattr(pkt, 'original_len', 0)
        view = _decode_view(pkt, linktype=linktype)
        for name in PROTOCOLS:
            if _has_protocol(view, name):
                entry[name] = entry.get(name, 0) + 1
    return [buckets[k] for k in sorted(buckets)]


@dataclass
class AnalysisResult:
    """Tudo o que foi concluído até o momento da coleta."""

    flows: list[FlowStats] = field(default_factory=list)
    streams: list[TcpStream] = field(default_factory=list)
    applications: dict[int, ApplicationData] = field(default_factory=dict)
    dns: list[DnsTransaction] = field(default_factory=list)
    http: list[HttpTransaction] = field(default_factory=list)
    tls: list[TlsSession] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    counters: dict[str, int] = field(default_factory=dict)
    extraction: ExtractionStats = field(default_factory=ExtractionStats)

    def restrict(self, indexes: set[int]) -> "AnalysisResult":
        """Mantém conexões, transações e achados que tocam os pacotes dados.

        A seleção vem depois da análise: descartar pacotes antes criaria lacunas
        e consultas sem resposta que não existem na captura.
        """
        def keep(packets: Iterable[int]) -> bool:
            return not indexes.isdisjoint(packets)

        streams = [item for item in self.streams if keep(item.packet_indexes)]
        numbers = {item.stream_id for item in streams}
        return AnalysisResult(
            [item for item in self.flows if keep(item.packet_indexes)], streams,
            {key: value for key, value in self.applications.items() if key in numbers},
            [item for item in self.dns if keep(item.packets)],
            [item for item in self.http if item.stream_id in numbers],
            [item for item in self.tls if item.stream_id in numbers],
            [item for item in self.findings if keep(item.packets)],
            self.counters, self.extraction)

    def summary(self) -> dict:
        latencies = [item.latency for item in self.dns if item.latency is not None]
        tcp = [flow for flow in self.flows if flow.protocol == "tcp"]
        return {
            "dns_queries": sum(len(item.query_packets) for item in self.dns),
            "dns_responses": sum(item.response_time is not None for item in self.dns),
            "dns_unanswered": sum(item.response_time is None for item in self.dns),
            "dns_avg_rtt_seconds": sum(latencies) / len(latencies) if latencies else None,
            "dns_max_rtt_seconds": max(latencies) if latencies else None,
            "http_transactions": len(self.http),
            "http_error_responses": sum(
                item.response is not None and item.response.fields["status"] >= 400
                for item in self.http),
            "tls_sessions": len(self.tls),
            "retransmission_flows": sum(flow.retransmissions > 0 for flow in tcp),
            "incomplete_tcp_handshakes": sum(flow.incomplete_handshake for flow in tcp),
            "reset_flows": sum(flow.tcp_rst > 0 for flow in tcp),
            "malformed_packets": self.counters.get("malformed", 0),
        }


class TrafficAnalyzer:
    """Motor incremental.

    Com ``retain=False`` streams e transações concluídos são entregues a
    ``on_stream`` e descartados, o que mantém a memória limitada.
    """

    def __init__(self, config: TrafficConfig | None = None, *, linktype: int = 1,
                 retain: bool = True, max_flows: int | None = None,
                 on_stream: Callable[[TcpStream, ApplicationData], None] | None = None) -> None:
        self.config = config or TrafficConfig()
        self.linktype = linktype
        self.engine = DissectionEngine(self.config.registry())
        self.diagnostics = Diagnostics(self.config.diagnostics)
        self.result = AnalysisResult()
        self._retain = retain
        self._on_stream = on_stream
        self._reassembler = TcpReassembler(
            overlap_policy="last" if self.config.reassembly.overlap_policy == "last" else "first")
        self._stats = self.result.extraction
        self._defragmenter = IpDefragmenter(self._stats)
        self._dns = DnsTracker(timeout=self.config.diagnostics.thresholds.dns_timeout)
        self._flows = FlowTable(
            timing=self.config.timing, services=self.config.services.names, max_flows=max_flows,
            max_indexes=None if retain else 20)
        self.now = 0.0

    # -- entrada ---------------------------------------------------------------

    def feed(self, packet: PcapPacket) -> None:
        self.now = max(self.now, packet.timestamp)
        self._stats.packets += 1
        self._count("packets")
        self._count("bytes", packet.original_len)
        fragments, rejected = self._stats.fragments, len(self._stats.checksum_failures)
        segment = extract_segment(packet, self.linktype, self._defragmenter, self._stats,
                                  self.config.reassembly.verify_checksums)
        if segment is not None:
            self._count("tcp")
            self._flows.add("tcp", (segment.src_ip, segment.src_port),
                            (segment.dst_ip, segment.dst_port), packet.index, packet.timestamp,
                            packet.original_len, segment.flags)
            self._reassembler.feed(segment)
        elif self._stats.fragments == fragments \
                and len(self._stats.checksum_failures) == rejected:
            # Fragmentos de TCP e segmentos rejeitados já foram contabilizados.
            self._other(packet)

    def _count(self, name: str, amount: int = 1) -> None:
        self.result.counters[name] = self.result.counters.get(name, 0) + amount

    def _other(self, packet: PcapPacket) -> None:
        dissected = self.engine.dissect(packet, self.linktype)
        if dissected.errors:
            self._count("malformed")
        ip = dissected.ip
        for layer in dissected.layers:
            if layer.protocol in ("udp", "sctp", "icmp", "icmpv6", "arp"):
                self._count(layer.protocol)
            if layer.protocol in ("udp", "sctp") and layer.fields and ip is not None:
                source = (ip.fields["src"], layer.fields["src_port"])
                target = (ip.fields["dst"], layer.fields["dst_port"])
                flow = self._flows.add(layer.protocol, source, target, packet.index,
                                       packet.timestamp, packet.original_len)
                last = dissected.layers[-1]
                if last is not layer and last.protocol != "data" and last.fields:
                    flow.application = last.protocol
                    if last.protocol == "dns" and layer.protocol == "udp":
                        for item in self._dns.feed(last.fields, source, target, "udp",
                                                   packet.index, packet.timestamp):
                            self._finish_dns(item)
        self.diagnostics.packet(dissected)

    # -- conclusão ---------------------------------------------------------------

    def _finish_dns(self, item: DnsTransaction) -> None:
        self._count("dns_transactions")
        self.diagnostics.dns(item, now=self.now)
        if self._retain:
            self.result.dns.append(item)

    def _finish_stream(self, stream: TcpStream) -> None:
        application = self.engine.dissect_stream(stream)
        self._count("streams")
        if application.error:
            self._count("dissector_failures")
        self._flows.attach(stream, application.protocol)
        self.diagnostics.stream(stream, application)
        if application.protocol == "http":
            for item in pair_http(stream, application.messages):
                self._count("http_transactions")
                self.diagnostics.http(item)
                if self._retain:
                    self.result.http.append(item)
        elif application.protocol == "tls":
            session = build_tls_session(stream, application.messages)
            self._count("tls_sessions")
            self.diagnostics.tls(session, stream)
            if self._retain:
                self.result.tls.append(session)
        elif application.protocol == "dns":
            for message in application.messages:
                client = message.direction == "client_to_server"
                source, target = ((stream.client, stream.server) if client
                                  else (stream.server, stream.client))
                for done in self._dns.feed(message.fields, source, target, "tcp",
                                           message.packets[-1], message.end_time):
                    self._finish_dns(done)
        if self._retain:
            self.result.streams.append(stream)
            self.result.applications[stream.stream_id] = application
        if self._on_stream is not None:
            self._on_stream(stream, application)

    def expire(self, *, max_bytes: int | None = None) -> None:
        """Conclui o que já terminou; chamado periodicamente na captura contínua."""
        pipeline = self.config.pipeline
        for stream in self._reassembler.expire(
                self.now, idle=pipeline.stream_idle_seconds,
                linger=pipeline.stream_linger_seconds, max_bytes=max_bytes):
            self._finish_stream(stream)
        for item in self._dns.expire(self.now):
            self._finish_dns(item)
        self.diagnostics.arp_pending(self.now)
        if not self._retain:
            failures = self._stats.checksum_failures
            self._count("checksum_failures", len(failures))
            failures.clear()

    @property
    def buffered_bytes(self) -> int:
        return self._reassembler.buffered

    @property
    def evicted_flows(self) -> int:
        return self._flows.evicted

    def finish(self) -> AnalysisResult:
        for stream in self._reassembler.finish():
            self._finish_stream(stream)
        for item in self._dns.finish():
            self._finish_dns(item)
        self.diagnostics.arp_pending(self.now, final=True)
        self._defragmenter.finish()
        self.engine.finish()
        result = self.result
        result.dns.sort(key=lambda item: item.query_time or item.response_time or 0.0)
        result.flows = self._flows.finish()
        result.findings = self.diagnostics.findings()
        return result


def analyze_capture(packets: Iterable[PcapPacket], *, linktype: int = 1,
                    config: TrafficConfig | None = None) -> AnalysisResult:
    analyzer = TrafficAnalyzer(config, linktype=linktype)
    for packet in packets:
        analyzer.feed(packet)
    return analyzer.finish()


def analysis_report(result: AnalysisResult, timeline: list[dict]) -> dict:
    """Relatório serializável usado por ``debug`` e ``export``."""
    return {
        "flow_count": len(result.flows),
        "flows": [flow.to_dict() for flow in result.flows],
        "findings": [finding.to_dict() for finding in result.findings],
        "timeline": timeline,
        "timing": timing_report(result),
        "extraction": result.extraction.to_dict(),
        "summary": result.summary(),
    }


def analyze_packets(packets: list[PcapPacket], *, linktype: int = 1,
                    config: TrafficConfig | None = None) -> dict:
    """Gera diagnóstico de debugging e indicadores de anomalia."""
    return analysis_report(analyze_capture(packets, linktype=linktype, config=config),
                           build_timeline(packets, linktype=linktype))


def event_timeline(result: AnalysisResult) -> list[dict]:
    """Linha do tempo dos eventos de cada sessão, em ordem de captura."""
    rows: list[dict] = []

    def add(time: float, kind: str, summary: str, flow: str | None, packets: list[int]) -> None:
        rows.append({"timestamp": time, "kind": kind, "summary": summary, "flow": flow,
                     "packets": packets})

    for stream in result.streams:
        add(stream.first_seen, "tcp.open", f"conexão {stream.state}", stream.key,
            stream.packet_indexes[:1])
        for event in stream.events:
            add(event["timestamp"], f"tcp.{event['kind']}", event["src"], stream.key,
                [event["packet_index"]])
        application = result.applications.get(stream.stream_id)
        for message in application.messages if application else ():
            add(message.start_time, f"{message.protocol}.{message.kind}", message.summary,
                stream.key, list(message.packets))
        add(stream.last_seen, "tcp.last", f"último pacote ({stream.state})", stream.key,
            stream.packet_indexes[-1:])
    for item in result.dns:
        label = f"{item.type} {item.name}"
        if item.transport == "udp":
            flow = f"udp:{item.client[0]}:{item.client[1]}->{item.server[0]}:{item.server[1]}"
            if item.query_time is not None:
                add(item.query_time, "dns.query", label, flow, item.query_packets)
            if item.response_time is not None:
                add(item.response_time, "dns.response", f"{label} {item.rcode}", flow,
                    [item.response_packet] if item.response_packet is not None else [])
    for finding in result.findings:
        add(finding.first_seen, "finding", f"{finding.rule.id}: {finding.rule.title}",
            finding.flow, finding.packets[:5])
    rows.sort(key=lambda row: (row["timestamp"], row["packets"][:1]))
    return rows

