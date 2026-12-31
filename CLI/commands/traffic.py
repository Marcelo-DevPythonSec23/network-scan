"""Handler do comando ``traffic``.

Aqui só há leitura de argumentos, seleção e apresentação; toda a análise está no
pacote ``traffic``, para que CLI e captura contínua usem o mesmo motor.
"""

from __future__ import annotations

import argparse
import errno
import json
import os
import signal
import sys
import threading
from dataclasses import replace
from typing import Callable, Iterable, Literal, cast

from CLI.commands.preprocess import run_preprocess
from CLI.engine import FILE_DESCRIPTOR_ERROR
from reporting.csv_safe import csv_text
from reporting.report import build_traffic_report, generate_traffic_report
from traffic.analysis import (
    AnalysisResult, analysis_report, analyze_capture, build_timeline, event_timeline,
)
from traffic.bpf import (
    MAX_SNAPLEN, BpfError, BpfFilter, filter_packets, iter_filter, linktype_name,
    resolve_linktype,
)
from traffic.capture import (
    LivePacket, PrivilegeError, is_capture_available, list_interfaces, start_live_capture,
    write_pcap,
)
from traffic.config import ConfigError, TrafficConfig, load_config
from traffic.decoders import decode_packet
from traffic.diagnostics import RULES
from traffic.dissect import DissectionEngine
from traffic.dissect.base import clean
from traffic.filters import apply_filters, iter_filtered, summarize_packets
from traffic.flows import aggregate_flows
from traffic.follow import printable, render_conversation, save_raw, select_streams
from traffic.libpcap_backend import LiveCapture, capture_live, is_available as libpcap_available
from traffic.pcap import CaptureReader, PcapFile, PcapPacket, PcapReadError, read_capture
from traffic.pipeline import CapturePipeline, FileSource, Limits, LiveSource, RotatingOutput
from traffic.reassembly import CLIENT_TO_SERVER, SERVER_TO_CLIENT, reassemble_tcp
from traffic.timing import timing_report
from traffic.writer import CaptureWriteError, format_for, make_writer, open_exclusive

_CRITERIA = ("host", "port", "protocol", "contains")


def _json(value: object) -> None:
    print(json.dumps(value, ensure_ascii=False, indent=2))


def _error(text: object) -> int:
    print(f"error: {text}", file=sys.stderr)
    return 2


def _config(args: argparse.Namespace) -> TrafficConfig:
    return load_config(getattr(args, "config", None))


def _criteria(args: argparse.Namespace) -> dict:
    found = {name: getattr(args, name, None) for name in _CRITERIA}
    found["filter_expr"] = getattr(args, "filter", None)
    return {name: value for name, value in found.items() if value not in (None, "")}


def _limited(items: list, args: argparse.Namespace) -> list:
    limit = getattr(args, "limit", 0) or 0
    return items[:limit] if limit > 0 else items


def _load_capture(file_path: str, *, bpf_filter: str | None = None) -> PcapFile | None:
    try:
        pcap = read_capture(file_path)
    except (OSError, PcapReadError) as exc:
        _error(f"could not read capture file: {exc}")
        return None
    if not bpf_filter:
        return pcap
    try:
        # O filtro roda sobre os pacotes já lidos: índices continuam sendo os do arquivo.
        packets = filter_packets(pcap.packets, bpf_filter, linktype=pcap.linktype)
    except BpfError as exc:
        _error(exc)
        return None
    return replace(pcap, packets=tuple(packets))


def _select(packets: Iterable[PcapPacket], args: argparse.Namespace,
            linktype: int) -> Iterable[PcapPacket]:
    """Seleção sob demanda, para comandos que não precisam da captura inteira."""
    if getattr(args, "bpf", None):
        packets = iter_filter(packets, args.bpf, linktype=linktype)
    criteria = _criteria(args)
    return iter_filtered(packets, linktype=linktype, **criteria) if criteria else packets


def _streaming(args: argparse.Namespace,
               consume: Callable[[CaptureReader, Iterable[PcapPacket]], int]) -> int:
    """Abre a captura e a entrega sem carregá-la na memória."""
    try:
        with open(args.file, "rb") as handle:
            reader = CaptureReader(handle)
            return consume(reader, _select(reader, args, reader.linktype))
    except PcapReadError as exc:
        return _error(f"could not read capture file: {exc}")
    except BpfError as exc:
        return _error(exc)
    except OSError as exc:
        return _error(f"could not read capture file: {exc}")


def _analyze(args: argparse.Namespace) -> tuple[PcapFile, list[PcapPacket], AnalysisResult] | None:
    """Analisa a captura inteira e só então aplica a seleção.

    Filtrar antes criaria lacunas TCP e consultas sem resposta inexistentes.
    """
    config = _config(args)
    pcap = _load_capture(args.file)
    if pcap is None:
        return None
    packets = list(pcap.packets)
    if getattr(args, "bpf", None):
        try:
            packets = filter_packets(packets, args.bpf, linktype=pcap.linktype)
        except BpfError as exc:
            _error(exc)
            return None
    packets = apply_filters(packets, linktype=pcap.linktype, **_criteria(args))
    result = analyze_capture(pcap.packets, linktype=pcap.linktype, config=config)
    if len(packets) != len(pcap.packets):
        result = result.restrict({packet.index for packet in packets})
    return pcap, packets, result


def _run_stats(args: argparse.Namespace, output_format: str) -> int:
    def consume(reader: CaptureReader, packets: Iterable[PcapPacket]) -> int:
        summary = summarize_packets(packets, linktype=reader.linktype)
        summary["file"] = args.file
        summary["format"] = reader.format
        summary["linktype"] = reader.linktype
        summary["warnings"] = list(reader.warnings)
        summary["metadata"] = reader.metadata.to_dict()
        if output_format == "json":
            _json(summary)
            return 0
        if output_format == "csv":
            names = ("total_packets", "tcp", "udp", "other", "dns", "http", "total_bytes",
                     "unique_hosts", "unique_ports")
            print(csv_text(names, [[summary[name] for name in names]]))
            return 0
        print(f"Arquivo de captura: {args.file}")
        print(f"  Formato: {reader.format}")
        print(f"  Linktype: {reader.linktype}")
        print(f"  Pacotes analisados: {summary['total_packets']}")
        print(f"  TCP: {summary['tcp']}")
        print(f"  UDP: {summary['udp']}")
        print(f"  DNS: {summary['dns']}")
        print(f"  HTTP: {summary['http']}")
        print(f"  Outros: {summary['other']}")
        others = {name: count for name, count in summary["protocols"].items()
                  if name not in ("tcp", "udp", "dns", "http")}
        if others:
            print("  Também: " + ", ".join(f"{name}={count}" for name, count in others.items()))
        print(f"  Bytes totais: {summary['total_bytes']}")
        print(f"  Hosts únicos: {summary['unique_hosts']}")
        print(f"  Portas únicas: {summary['unique_ports']}")
        print(f"  Janela temporal: {summary.get('first_seen')} -> {summary.get('last_seen')} ({summary.get('duration_seconds', 0):.6f}s)")
        if summary.get('top_sources'):
            top = ', '.join(f"{item['key']}({item['count']})" for item in summary['top_sources'][:5])
            print(f"  Top origens: {top}")
        if summary.get('top_destinations'):
            top = ', '.join(f"{item['key']}({item['count']})" for item in summary['top_destinations'][:5])
            print(f"  Top destinos: {top}")
        if summary.get('top_ports'):
            top = ', '.join(f"{item['key']}({item['count']})" for item in summary['top_ports'][:5])
            print(f"  Top portas: {top}")
        for warning in reader.warnings:
            print(f"  Aviso: {warning}")
        return 0

    return _streaming(args, consume)


def _run_read(args: argparse.Namespace, output_format: str) -> int:
    engine = DissectionEngine(_config(args).registry())
    pcap = _load_capture(args.file)
    if pcap is None:
        return 2
    # Decodifica a captura inteira: um fragmento fora da seleção pode completar outro.
    try:
        packets = list(_select(pcap.packets, args, pcap.linktype))
    except BpfError as exc:
        return _error(exc)
    packets = _limited(packets, args)
    wanted = {packet.index for packet in packets}
    last = max(wanted, default=0)
    decoded = {}
    for packet in pcap.packets:
        if packet.index > last:
            break
        item = engine.dissect(packet, pcap.linktype)
        if packet.index in wanted:
            decoded[packet.index] = item

    if output_format == "json":
        _json([{
            "index": packet.index, "timestamp": packet.timestamp,
            "captured_len": packet.captured_len, "original_len": packet.original_len,
            "comments": list(packet.comments),
            "decoded": decode_packet(packet.data, pcap.linktype if packet.linktype is None
                                     else packet.linktype),
            **decoded[packet.index].to_dict(),
        } for packet in packets])
        return 0
    rows = []
    for packet in packets:
        item = decoded[packet.index]
        ip, transport = item.ip, item.get("tcp") or item.get("udp") or item.get("sctp")
        ports = transport.fields if transport else {}
        source, target = item.endpoints()
        rows.append((packet, item, source, target, ip.fields.get("protocol", "") if ip else "",
                     ports.get("src_port", ""), ports.get("dst_port", "")))
    if output_format == "csv":
        print(csv_text(
            ("index", "timestamp", "src", "dst", "protocol", "src_port", "dst_port", "length",
             "layers", "summary"),
            [(packet.index, packet.timestamp, source, target, number, sport, dport,
              packet.original_len, "/".join(item.protocols), item.summary)
             for packet, item, source, target, number, sport, dport in rows]))
        return 0
    print(f"Arquivo de captura: {args.file}")
    print(f"  Formato: {pcap.format}")
    print(f"  Linktype: {pcap.linktype}")
    print(f"  Pacotes exibidos: {len(packets)} de {pcap.packet_count}")
    for warning in pcap.warnings:
        print(f"  Aviso: {warning}")
    print()
    for packet, item, source, target, number, *_ in rows:
        last_layer = next((layer for layer in reversed(item.layers) if layer.protocol != "data"),
                          None)
        label = last_layer.protocol.upper() if last_layer else "DATA"
        print(f"#{packet.index} t={packet.timestamp:.6f} {source} -> {target} proto={number or '-'} "
              f"len={packet.original_len} {label} {item.summary}".rstrip())
        for error in item.errors:
            print(f"    ! {clean(error)}")
        for comment in packet.comments:
            print(f"    # {clean(comment)}")
        if getattr(args, "verbose", False):
            for layer in item.layers:
                print(f"    {layer.protocol} [offset {layer.offset}, {layer.length} bytes]")
                for name, value in layer.fields.items():
                    print(f"      {name}: {clean(value, 400)}")
    return 0


def _run_flows(args: argparse.Namespace, output_format: str) -> int:
    analyzed = _analyze(args)
    if analyzed is None:
        return 2
    flows = analyzed[2].flows
    group = getattr(args, "group_by", None)
    if group:
        rows = _limited(aggregate_flows(flows, group,
                                        interval=getattr(args, "interval", None) or 60), args)
        if output_format == "json":
            _json({"file": args.file, "group_by": group, "groups": rows})
        elif output_format == "csv":
            names = ("key", "flows", "packets", "bytes", "retransmissions", "resets",
                     "first_seen", "last_seen")
            print(csv_text(names, [[row[name] for name in names] for row in rows]))
        else:
            print(f"Fluxos agrupados por {group}: {len(rows)} grupos")
            for row in rows:
                print(f"- {row['key']} fluxos={row['flows']} pacotes={row['packets']} "
                      f"bytes={row['bytes']} retrans={row['retransmissions']} rst={row['resets']}")
        return 0
    flows = _limited(flows, args)
    if output_format == "json":
        _json([flow.to_dict() for flow in flows])
    elif output_format == "csv":
        print(csv_text(
            ("protocol", "src_ip", "src_port", "dst_ip", "dst_port", "packets", "bytes",
             "duration_seconds", "retransmissions", "resets", "incomplete_handshake",
             "initiator", "state", "service", "application", "packets_a_to_b", "bytes_a_to_b",
             "packets_b_to_a", "bytes_b_to_a"),
            [(flow.protocol, flow.src_ip, flow.src_port, flow.dst_ip, flow.dst_port,
              flow.packet_count, flow.bytes_total, f"{flow.duration_seconds:.6f}",
              flow.retransmissions, flow.tcp_rst, flow.incomplete_handshake,
              "" if flow.initiator is None else "{}:{}".format(*flow.initiator), flow.state,
              flow.service, flow.application, flow.packets_a_to_b, flow.bytes_a_to_b,
              flow.packets_b_to_a, flow.bytes_b_to_a) for flow in flows]))
    else:
        print(f"Fluxos reconstruídos: {len(flows)}")
        for flow in flows:
            print(f"- {flow.key} packets={flow.packet_count} bytes={flow.bytes_total} "
                  f"dur={flow.duration_seconds:.6f}s retrans={flow.retransmissions} "
                  f"rst={flow.tcp_rst} incomplete={str(flow.incomplete_handshake).lower()}")
            origin = "{}:{}".format(*flow.initiator) if flow.initiator else "?"
            print(f"  iniciado por {origin}; a->b {flow.packets_a_to_b}/{flow.bytes_a_to_b}B, "
                  f"b->a {flow.packets_b_to_a}/{flow.bytes_b_to_a}B; "
                  f"estado={flow.state or '-'} aplicação={flow.application or '-'} "
                  f"serviço={flow.service or '-'}")
            print(f"  packets={flow.packet_indexes[:20]}"
                  f"{'...' if len(flow.packet_indexes) > 20 else ''}")
    return 0


def _run_timeline(args: argparse.Namespace, output_format: str) -> int:
    if getattr(args, "events", False):
        analyzed = _analyze(args)
        if analyzed is None:
            return 2
        events = _limited(event_timeline(analyzed[2]), args)
        if output_format == "json":
            _json({"file": args.file, "events": events})
        elif output_format == "csv":
            print(csv_text(("timestamp", "kind", "summary", "flow", "packets"),
                           [(row["timestamp"], row["kind"], row["summary"], row["flow"],
                             " ".join(map(str, row["packets"]))) for row in events]))
        else:
            print(f"Eventos: {args.file} ({len(events)})")
            start = events[0]["timestamp"] if events else 0.0
            for row in events:
                print(f"+{row['timestamp'] - start:.6f}s {row['kind']} {clean(row['summary'])} "
                      f"[{row['flow'] or '-'}] pacotes={row['packets'][:5]}")
        return 0
    bucket = getattr(args, "bucket_seconds", 1) or 1

    def consume(reader: CaptureReader, packets: Iterable[PcapPacket]) -> int:
        timeline = _limited(build_timeline(packets, linktype=reader.linktype,
                                           bucket_seconds=bucket), args)
        names = ("bucket_start", "packets", "bytes", "tcp", "udp", "dns", "http")
        if output_format == "json":
            _json({"file": args.file, "format": reader.format, "buckets": timeline})
        elif output_format == "csv":
            print(csv_text(names, [[row[name] for name in names] for row in timeline]))
        else:
            print(f"Timeline: {args.file}")
            print(f"  Buckets: {len(timeline)} (bucket={bucket}s)")
            for row in timeline:
                print(f"- t={row['bucket_start']} "
                      + " ".join(f"{name}={row[name]}" for name in names[1:]))
        return 0

    return _streaming(args, consume)


def _run_export(args: argparse.Namespace, output_format: str) -> int:
    analyzed = _analyze(args)
    if analyzed is None:
        return 2
    pcap, packets, result = analyzed
    analysis = analysis_report(result, build_timeline(
        packets, linktype=pcap.linktype, bucket_seconds=getattr(args, "bucket_seconds", 1) or 1))
    report = build_traffic_report(
        file_path=args.file, capture_format=pcap.format,
        summary={**summarize_packets(packets, linktype=pcap.linktype), **analysis["summary"]},
        flows=_limited(analysis["flows"], args), findings=_limited(analysis["findings"], args),
        timeline=analysis["timeline"], warnings=pcap.warnings)
    report["streams"] = [stream.to_dict() for stream in _limited(result.streams, args)]
    report["transactions"] = {
        "dns": [item.to_dict() for item in _limited(result.dns, args)],
        "http": [item.to_dict() for item in _limited(result.http, args)],
        "tls": [item.to_dict() for item in _limited(result.tls, args)]}
    report["timing"] = analysis["timing"]
    report["extraction"] = analysis["extraction"]
    report["capture_metadata"] = pcap.metadata.to_dict()
    report["analysis_config"] = _config(args).to_dict()
    report["selection"] = {**_criteria(args), "bpf": getattr(args, "bpf", None)}
    rendered = generate_traffic_report(
        report, output_format=cast(Literal["text", "json", "csv"], output_format))
    output_path = getattr(args, "output", None)
    if not output_path:
        print(rendered)
        return 0
    try:
        with open(output_path, "w", encoding="utf-8") as handle:
            handle.write(rendered.rstrip("\n") + "\n")
    except OSError as exc:
        return _error(f"não foi possível salvar o relatório: {exc}")
    print(f"Relatório de tráfego salvo em: {output_path}")
    print(f"  Fluxos: {len(report['flows'])}  Achados: {len(report['findings'])}  "
          f"Streams: {len(report['streams'])}")
    return 0


def _run_debug(args: argparse.Namespace, output_format: str) -> int:
    analyzed = _analyze(args)
    if analyzed is None:
        return 2
    pcap, packets, result = analyzed
    rules = getattr(args, "rule", None)
    if rules:
        unknown = [rule for rule in rules if rule not in RULES]
        if unknown:
            return _error(f"regra desconhecida: {', '.join(unknown)} (veja 'traffic rules')")
        result.findings = [item for item in result.findings if item.rule.id in rules]
    report = analysis_report(result, build_timeline(packets, linktype=pcap.linktype))
    report["file"] = args.file
    report["format"] = pcap.format
    report["warnings"] = list(pcap.warnings)
    findings = report["findings"] = _limited(report["findings"], args)
    if output_format == "json":
        _json(report)
        return 0
    if output_format == "csv":
        print(csv_text(
            ("severity", "category", "title", "flow", "packet_index", "rule", "status",
             "confidence", "count", "first_seen", "last_seen", "packets"),
            [(row["severity"], row["category"], row["title"], row["flow"],
              row["evidence"].get("packet_index", ""), row["rule"], row["status"],
              row["confidence"], row["count"], row["first_seen"], row["last_seen"],
              " ".join(map(str, row["packets"]))) for row in findings]))
        return 0
    summary = report["summary"]
    print(f"Diagnóstico de tráfego: {args.file}")
    print(f"  Formato: {pcap.format}")
    print(f"  Fluxos: {report['flow_count']}")
    print(f"  Consultas DNS: {summary['dns_queries']} (respostas: {summary['dns_responses']})")
    print(f"  HTTP erros: {summary['http_error_responses']}")
    print(f"  Fluxos com retransmissão: {summary['retransmission_flows']}")
    print(f"  Handshakes TCP incompletos: {summary['incomplete_tcp_handshakes']}")
    print(f"  Fluxos com RST: {summary['reset_flows']}")
    for warning in pcap.warnings:
        print(f"  Aviso: {warning}")
    print()
    if not findings:
        print("Nenhum indicador de debugging/anomalia detectado pelos checks atuais.")
    for row in findings:
        print(f"[{row['severity'].upper()}] {row['title']} ({row['rule']})")
        print(f"  tipo: {row['status']}  confiança: {row['confidence']}  "
              f"ocorrências: {row['count']}")
        print(f"  categoria: {row['category']}")
        if row["flow"]:
            print(f"  fluxo: {row['flow']}")
        print(f"  detalhe: {clean(row['description'], 500)}")
        print(f"  evidencia: {clean(row['evidence'], 600)}")
        print(f"  pacotes: {row['packets'][:20]}{'...' if row['packet_total'] > 20 else ''}")
        if row["alternatives"]:
            print(f"  explicações possíveis: {'; '.join(row['alternatives'])}")
        if row["limitations"]:
            print(f"  limitações: {' '.join(row['limitations'])}")
    return 0


def _run_app(args: argparse.Namespace, output_format: str) -> int:
    """Transações DNS e HTTP e sessões TLS, lidas dos streams remontados."""
    analyzed = _analyze(args)
    if analyzed is None:
        return 2
    result = analyzed[2]
    kind = getattr(args, "kind", None) or "all"
    dns, http, tls = ([] if kind not in ("all", name) else _limited(items, args) for name, items
                      in (("dns", result.dns), ("http", result.http), ("tls", result.tls)))
    if output_format == "json":
        messages = []
        if getattr(args, "messages", False):
            messages = [{"flow": stream.key, "session": stream.session,
                         **result.applications[stream.stream_id].to_dict()}
                        for stream in _limited(result.streams, args)]
        _json({"file": args.file, "dns": [item.to_dict() for item in dns],
               "http": [item.to_dict() for item in http], "tls": [item.to_dict() for item in tls],
               **({"streams": messages} if getattr(args, "messages", False) else {})})
        return 0
    rows: list[tuple] = []
    for query in dns:
        answers = " ".join(str(row["data"]) for row in query.answers)
        rows.append(("dns", query.query_time or query.response_time, query.client[0],
                     query.server[0], f"{query.type} {query.name}",
                     query.rcode or "sem resposta observada", query.latency, answers,
                     query.packets))
    for item in http:
        request, response = item.request, item.response
        first = request or response
        assert first is not None
        fields = request.fields if request else {}
        rows.append(("http", first.start_time, item.flow, fields.get("host") or "",
                     f"{fields['method']} {fields['target']}" if request else "(não observada)",
                     response.fields["status"] if response else "sem resposta observada",
                     item.latency, response.fields.get("content_type") or "" if response else "",
                     item.packets))
    for session in tls:
        chosen = session.selected or {}
        rows.append(("tls", session.start_time, session.flow, session.server_name or "",
                     " ".join(str(chosen[key]) for key in ("version", "cipher", "alpn")
                              if chosen.get(key)), session.state, session.handshake_seconds,
                     session.certificates[0].get("subject", "") if session.certificates else "",
                     session.packets))
    if output_format == "csv":
        print(csv_text(("protocol", "timestamp", "source", "target", "request", "result",
                        "latency_seconds", "detail", "packets"),
                       [(*row[:-1], " ".join(map(str, row[-1]))) for row in rows]))
        return 0
    print(f"Aplicação: {args.file} (dns={len(dns)} http={len(http)} tls={len(tls)})")
    for name, _, source, target, request, outcome, latency, detail, packets in rows:
        timing = f" {latency * 1000:.3f}ms" if latency is not None else ""
        print(f"- {name.upper()} {source} -> {target or '-'}: {clean(request)} => {clean(outcome)}"
              f"{timing}{' | ' + clean(detail) if detail else ''} pacotes={packets[:6]}")
    return 0


def _run_timing(args: argparse.Namespace, output_format: str) -> int:
    analyzed = _analyze(args)
    if analyzed is None:
        return 2
    report = timing_report(analyzed[2])
    measures = {name: value for name, value in report.items()
                if name not in ("unit", "idle_periods", "bursts")}
    columns = ("count", "min", "p50", "p95", "p99", "max", "mean")
    if output_format == "json":
        _json({"file": args.file, **report})
    elif output_format == "csv":
        print(csv_text(("measure", *columns), [
            (name, *(value[column] for column in columns))
            for name, value in measures.items() if value]))
    else:
        print(f"Tempos (segundos) no ponto de captura: {args.file}")
        for name, value in measures.items():
            print(f"  {name}: " + (" ".join(
                f"{column}={value[column]:.6f}" if column != "count" else f"n={value[column]}"
                for column in columns) if value else "sem amostras"))
        for label, key in (("Períodos ociosos", "idle_periods"), ("Rajadas", "bursts")):
            print(f"  {label}: {len(report[key])}")
            for row in _limited(report[key], args)[:20]:
                print(f"    {row['flow']} {row['seconds']:.6f}s"
                      + (f" pacotes={row['packets']}" if "packets" in row else ""))
    return 0


def _run_save(args: argparse.Namespace, output_format: str) -> int:
    """Grava os pacotes selecionados sem carregar a captura na memória."""
    output = args.output
    kind = format_for(output, getattr(args, "file_format", None))
    overwrite = getattr(args, "overwrite", False)
    if os.path.exists(output) and os.path.exists(args.file) and os.path.samefile(output, args.file):
        return _error("a saída não pode ser o próprio arquivo de entrada")

    def consume(reader: CaptureReader, packets: Iterable[PcapPacket]) -> int:
        try:
            stream = open_exclusive(output, overwrite=overwrite)
        except FileExistsError:
            return _error(f"{output} já existe (use --overwrite)")
        except OSError as exc:
            return _error(f"não foi possível criar {output}: {exc}")
        try:
            with stream:
                writer = make_writer(
                    stream, kind, linktype=reader.linktype, metadata=reader.metadata,
                    comment=getattr(args, "comment", None),
                    include_secrets=getattr(args, "include_secrets", False))
                for packet in packets:
                    writer.write(packet)
                writer.close()
        except BaseException as exc:
            os.unlink(output)  # um arquivo parcial passaria por evidência completa
            if isinstance(exc, CaptureWriteError):
                return _error(exc)
            raise
        summary = {"output": output, "format": kind, "packets": writer.packets,
                   "source": args.file, "warnings": list(reader.warnings)}
        if output_format == "json":
            _json(summary)
        elif output_format == "csv":
            print(csv_text(("output", "format", "packets", "source"),
                           [(output, kind, writer.packets, args.file)]))
        else:
            print(f"Salvos {writer.packets} pacotes em {output} ({kind})")
            for warning in reader.warnings:
                print(f"  Aviso: {warning}")
        return 0

    return _streaming(args, consume)


def _run_rules(args: argparse.Namespace, output_format: str) -> int:
    settings = _config(args).diagnostics
    rows = [{**rule.to_dict(), "severity": settings.severity.get(rule.id, rule.severity),
             "enabled": rule.id not in settings.disabled} for rule in RULES.values()]
    if output_format == "json":
        _json({"rules": rows})
    elif output_format == "csv":
        names = ("id", "enabled", "severity", "status", "category", "title", "description")
        print(csv_text(names, [[row[name] for name in names] for row in rows]))
    else:
        print(f"Regras de diagnóstico: {len(rows)}")
        for row in rows:
            print(f"- {row['id']} [{row['severity']}] {row['status']}"
                  f"{'' if row['enabled'] else ' (desativada)'}: {row['title']}")
    return 0


def _run_dissectors(args: argparse.Namespace, output_format: str) -> int:
    rows = _config(args).registry().describe()
    chosen = getattr(args, "protocol", None)
    if chosen:
        rows = [row for row in rows if row["protocol"] == chosen]
        if not rows:
            return _error(f"dissector desconhecido: {chosen}")
    if output_format == "json":
        _json({"dissectors": rows})
        return 0
    if output_format == "csv":
        print(csv_text(("protocol", "title", "kind", "enabled", "bindings", "fields"),
                       [(row["protocol"], row["title"], row["kind"], row["enabled"],
                         " ".join(f"{item['table']}:{item['key']}" for item in row["bindings"]),
                         " ".join(row["fields"])) for row in rows]))
        return 0
    for row in rows:
        keys = ", ".join(f"{item['table']}={item['key']}" for item in row["bindings"])
        print(f"- {row['protocol']} ({row['kind']}){'' if row['enabled'] else ' DESATIVADO'}: "
              f"{row['title']} [{keys or 'só heurística'}]")
        if chosen:
            for name, text in row["fields"].items():
                print(f"    {name}: {text}")
            for label, key in (("valida", "validations"), ("limitação", "limitations")):
                for text in row[key]:
                    print(f"    {label}: {text}")
    return 0


def _run_config(args: argparse.Namespace, _output_format: str) -> int:
    """Mostra a configuração efetiva; o resultado pode ser usado em ``--config``."""
    config = _config(args)
    config.registry()  # valida plugins e protocolos citados
    values = config.to_dict()
    del values["source"]
    _json(values)
    return 0


def _run_monitor(args: argparse.Namespace, _output_format: str) -> int:
    """Captura e analisa continuamente; um evento JSON por linha em stdout."""
    config = _config(args)
    settings = config.pipeline
    for option, name in (("queue_size", "queue_packets"), ("backpressure", "backpressure"),
                         ("rotate_bytes", "rotate_bytes"), ("rotate_files", "rotate_files"),
                         ("statistics_interval", "statistics_interval")):
        value = getattr(args, option, None)
        if value is not None:
            setattr(settings, name, value)
    if settings.queue_packets < 1:
        return _error("--queue-size deve ser positivo")
    limits = Limits(max(getattr(args, "duration", 0) or 0, 0),
                    max(getattr(args, "max_packets", 0) or 0, 0),
                    max(getattr(args, "max_bytes", 0) or 0, 0))
    with_streams = getattr(args, "streams", False)

    def emit(event: dict) -> None:
        print(json.dumps(event, ensure_ascii=False, separators=(",", ":")), flush=True)

    def execute(source: LiveSource | FileSource) -> int:
        path = getattr(args, "output", None)
        output = None
        if path:
            try:
                output = RotatingOutput(
                    path, format_for(path), source, rotate_bytes=settings.rotate_bytes,
                    keep=settings.rotate_files, overwrite=getattr(args, "overwrite", False))
            except FileExistsError as exc:
                return _error(f"{exc.filename} já existe (use --overwrite)")
        pipeline = CapturePipeline(source, emit, config=config, limits=limits, output=output,
                                   streams=with_streams)
        previous = {}
        if threading.current_thread() is threading.main_thread():
            for number in (signal.SIGINT, signal.SIGTERM):
                previous[number] = signal.signal(number, lambda *_: pipeline.stop())
        try:
            report = pipeline.run()
        except BrokenPipeError:
            # O leitor de stdout saiu; evita novo erro no encerramento do Python.
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
            return 1
        finally:
            for number, handler in previous.items():
                signal.signal(number, handler)
        if report.error:
            print(f"error: {report.error}", file=sys.stderr)
            return 1
        return 0

    bpf = getattr(args, "bpf", None)
    try:
        if getattr(args, "read", None):
            if bpf:
                return _error("--bpf no monitor vale só para captura ao vivo; "
                              "filtre antes com 'traffic save'")
            with open(args.read, "rb") as handle:
                return execute(FileSource(CaptureReader(handle)))
        if not libpcap_available():
            return _error("a captura contínua exige a libpcap")
        with LiveCapture(getattr(args, "interface", None), bpf_filter=bpf,
                         snaplen=getattr(args, "snaplen", None) or MAX_SNAPLEN,
                         buffer_size=getattr(args, "buffer_size", None)) as capture:
            for warning in capture.warnings:
                print(f"aviso: {warning}", file=sys.stderr)
            return execute(LiveSource(capture, bpf_filter=bpf))
    except (PcapReadError, CaptureWriteError, ValueError, OSError) as exc:
        return _error(f"captura falhou: {exc}")


def _run_follow(args: argparse.Namespace, output_format: str) -> int:
    """Follow Stream: remonta as conexões e só então aplica a seleção."""
    pcap = _load_capture(args.file, bpf_filter=getattr(args, "bpf", None))
    if pcap is None:
        return 2
    packets = list(pcap.packets)
    settings = _config(args).reassembly
    chosen = getattr(args, "overlap_policy", None) or settings.overlap_policy
    policy: Literal["first", "last"] = "last" if chosen == "last" else "first"
    result = reassemble_tcp(
        packets, linktype=pcap.linktype, overlap_policy=policy,
        verify_checksum=getattr(args, "verify_checksums", False) or settings.verify_checksums,
    )
    streams = select_streams(
        result.streams, packets, linktype=pcap.linktype,
        host=getattr(args, "host", None), port=getattr(args, "port", None),
        contains=getattr(args, "contains", None), filter_expr=getattr(args, "filter", None),
    )
    flow_key = getattr(args, "flow", None)
    if flow_key:
        streams = [stream for stream in streams if stream.key == flow_key]
    stream_id = getattr(args, "stream", None)
    if stream_id is not None:
        streams = [stream for stream in streams if stream.stream_id == stream_id]
    limit = getattr(args, "limit", 0)
    if limit and limit > 0:
        streams = streams[:limit]

    view = getattr(args, "view", None) or "summary"
    side = getattr(args, "direction", None) or "both"
    direction = {"client": CLIENT_TO_SERVER, "server": SERVER_TO_CLIENT}.get(side, "both")
    prefix = getattr(args, "save_raw", None)
    if prefix:
        try:
            for stream in streams:
                for path in save_raw(stream, prefix):
                    print(f"stream bruto salvo: {path}", file=sys.stderr)
        except OSError as exc:
            print(f"error: não foi possível salvar o stream: {exc}", file=sys.stderr)
            return 2

    if output_format == "json":
        print(json.dumps({
            "file": args.file, "format": pcap.format,
            "overlap_policy": policy,
            "extraction": result.stats.to_dict(), "warnings": list(pcap.warnings),
            "streams": [stream.to_dict(include_data=view != "summary") for stream in streams],
        }, ensure_ascii=False, indent=2))
        return 0
    if output_format == "csv":
        rows = []
        for stream in streams:
            row = stream.to_dict()
            for name in ("a_to_b", "b_to_a"):
                rows += [(stream.key, name, seg["packet_index"], seg["seq"], seg["payload_len"],
                          f"{seg['src_ip']}:{seg['src_port']}", f"{seg['dst_ip']}:{seg['dst_port']}",
                          stream.session, seg["stream_offset"], seg["gap_before"], seg["state"])
                         for seg in row["directions"][name]["segments"]]
        print(csv_text(("flow", "direction", "packet_index", "seq", "payload_len", "src", "dst",
                        "session", "stream_offset", "gap_before", "state"), rows))
        return 0

    print(f"TCP streams: {args.file}")
    for warning in pcap.warnings:
        print(f"  Aviso: {warning}")
    stats = result.stats
    if stats.malformed or stats.checksum_failures or stats.datagrams_incomplete:
        print(f"  Fora da remontagem: malformados={stats.malformed} "
              f"checksum inválido={len(stats.checksum_failures)} "
              f"datagramas IP incompletos={stats.datagrams_incomplete}")
    if not streams:
        print("  (no TCP streams found for current filters)")
    for stream in streams:
        print(f"- [{stream.stream_id}] {stream.client[0]}:{stream.client[1]} -> "
              f"{stream.server[0]}:{stream.server[1]} estado={stream.state} "
              f"sessão={stream.session} pacotes={len(stream.packet_indexes)} "
              f"completo={'sim' if stream.complete else 'não'} papéis={stream.role_source}")
        print(f"  chave: {stream.key}")
        for name, data in stream.directions.items():
            if direction not in ("both", name):
                continue
            confidence, reasons = data.confidence()
            print(f"  {name}: bytes={data.captured_bytes} trechos={len(data.chunks)} "
                  f"ausentes={data.missing_bytes} retransmitidos={len(data.retransmitted_ranges)} "
                  f"conflitos={len(data.conflicts)} confiança={confidence}"
                  + (f" ({'; '.join(reasons)})" if reasons else ""))
            if view == "summary" and data.chunks:
                print(f"    preview: {printable(data.chunks[0].data[:200])}")
        counts = stream.event_counts()
        if counts:
            print("  eventos: " + ", ".join(f"{kind}={count}" for kind, count in counts.items()))
        if view != "summary":
            print(render_conversation(stream, view=view, direction=direction))
    return 0


def _run_bpf(args: argparse.Namespace, output_format: str) -> int:
    """Valida e desmonta uma expressão BPF; opcionalmente conta pacotes."""
    try:
        linktype = resolve_linktype(getattr(args, "linktype", None) or "EN10MB")
        with BpfFilter(args.expression, linktype=linktype,
                       optimize=not getattr(args, "no_optimize", False)) as program:
            instructions = program.instructions
        name = linktype_name(linktype)
    except BpfError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    matched = total = None
    if getattr(args, "file", None):
        pcap = _load_capture(args.file)
        if pcap is None:
            return 2
        try:
            matched = len(filter_packets(pcap.packets, args.expression, linktype=pcap.linktype))
        except BpfError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        total = pcap.packet_count
    if output_format == "json":
        print(json.dumps({
            "expression": args.expression, "linktype": linktype, "linktype_name": name,
            "instruction_count": len(instructions),
            "instructions": [item.to_dict() for item in instructions],
            "file": getattr(args, "file", None),
            "matched_packets": matched, "total_packets": total,
        }, ensure_ascii=False, indent=2))
    elif output_format == "csv":
        print("index,code,jt,jf,k")
        for index, item in enumerate(instructions):
            print(f"{index},{item.code},{item.jt},{item.jf},{item.k}")
    else:
        print(f"BPF válido: {len(instructions)} instruções, linktype {linktype} ({name or '?'})")
        for item in instructions:
            print(item.text)
        if matched is not None:
            print(f"Pacotes selecionados: {matched} de {total} ({args.file})")
    return 0


def _run_interfaces(args: argparse.Namespace, output_format: str) -> int:
    interfaces = list_interfaces()
    if output_format == "json":
        print(json.dumps({"interfaces": interfaces, "capture_available": is_capture_available()}, ensure_ascii=False, indent=2))
    elif output_format == "csv":
        print("name,state,is_up,mac,mtu")
        for iface in interfaces:
            print(f"{iface.get('name','')},{iface.get('state','')},{str(iface.get('is_up',False)).lower()},{iface.get('mac','') or ''},{iface.get('mtu','') or ''}")
    else:
        print("Interfaces de rede (seleção de captura):")
        if not interfaces:
            print("  (nenhuma interface encontrada em /sys/class/net)")
        for iface in interfaces:
            print(f"- {iface.get('name')} state={iface.get('state')} up={str(iface.get('is_up',False)).lower()} mac={iface.get('mac') or '-'} mtu={iface.get('mtu') or '-'}")
        print(f"  Captura live disponível (raw socket): {str(is_capture_available()).lower()}")
    return 0


def _run_backends(args: argparse.Namespace, output_format: str) -> int:
    from traffic.native_fast import is_available as native_fast_available
    backend_info: dict[str, dict[str, object]] = {
        "python_parser": {"available": True, "description": "Pure-Python PCAP/PCAPNG minimal parser (stdlib)"},
        "libpcap_ctypes": {"available": libpcap_available(), "description": "Optional libpcap backend via ctypes: BPF filters and live capture"},
        "native_c_fast": {"available": native_fast_available(), "description": "Optional native C helper (ctypes) for batch IPv4/TCP header parsing"},
    }
    if output_format == "json":
        print(json.dumps({"backends": backend_info}, ensure_ascii=False, indent=2))
    elif output_format == "csv":
        print("name,available,description")
        for bname, binfo in backend_info.items():
            print(f"{bname},{str(binfo['available']).lower()},{binfo['description']}")
    else:
        print("Traffic backends:")
        for bname, binfo in backend_info.items():
            print(f"- {bname}: available={str(binfo['available']).lower()} ({binfo['description']})")
    return 0


def _run_live(args: argparse.Namespace, _output_format: str) -> int:
    bpf_filter = getattr(args, "bpf", None)
    snaplen = getattr(args, "snaplen", None)
    buffer_size = getattr(args, "buffer_size", None)
    linktype = 1
    capture_stats = None
    capture_warnings: list[str] = []
    if bpf_filter or snaplen or buffer_size:
        if not libpcap_available():
            print("error: --bpf/--snaplen/--buffer-size exigem a libpcap", file=sys.stderr)
            return 2
        try:
            captured = capture_live(
                interface=getattr(args, "interface", None),
                timeout=getattr(args, "timeout", 10.0),
                max_packets=getattr(args, "max_packets", 1000),
                bpf_filter=bpf_filter,
                snaplen=snaplen or MAX_SNAPLEN,
                buffer_size=buffer_size,
            )
        except (OSError, ValueError) as exc:
            print(f"error: captura falhou: {exc}", file=sys.stderr)
            return 2
        linktype = captured.linktype
        capture_stats = captured.statistics()
        capture_warnings = captured.warnings
        live_packets = [
            LivePacket(row["timestamp"], row["data"], linktype, row["original_len"])
            for row in captured.packets
        ]
    else:
        if not is_capture_available():
            print(
                "error: captura em tempo real requer privilégios de root "
                "(raw sockets). Use 'traffic read' com um arquivo PCAP.",
                file=sys.stderr,
            )
            return 2

        try:
            live_packets = start_live_capture(
                interface=getattr(args, "interface", None),
                timeout=getattr(args, "timeout", 10.0),
                max_packets=getattr(args, "max_packets", 1000),
            )
        except PrivilegeError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        except OSError as exc:
            if exc.errno in {errno.EMFILE, errno.ENFILE}:
                print(FILE_DESCRIPTOR_ERROR, file=sys.stderr)
                return 1
            print(f"error: captura falhou: {exc}", file=sys.stderr)
            return 2

    summary = summarize_packets(
        [
            type("P", (), {
                "timestamp": p.timestamp,
                "original_len": p.original_len or len(p.data),
                "data": p.data,
                "index": i,
                "captured_len": len(p.data),
            })()
            for i, p in enumerate(live_packets)
        ],
        linktype=linktype,
    )
    output_file = getattr(args, "output", None)
    manifest_file = None
    if output_file:
        write_pcap(output_file, live_packets, linktype=linktype)
        manifest_file = output_file + ".manifest.json"
        manifest = {
            "session_type": "live_capture",
            "output_pcap": output_file,
            "interface": getattr(args, "interface", None),
            "timeout_seconds": getattr(args, "timeout", 10.0),
            "max_packets": getattr(args, "max_packets", 1000),
            "captured_packets": len(live_packets),
            "bpf_filter": bpf_filter,
            "linktype": linktype,
            "capture_statistics": capture_stats,
            "warnings": capture_warnings,
            "summary": summary,
            "limitations": [
                "Pause/resume interactive session is not implemented; use repeated captures with separate output files and analyze/export individually.",
                "Capture requires raw socket privileges/root on Linux.",
            ],
        }
        with open(manifest_file, "w", encoding="utf-8") as fh:
            json.dump(manifest, fh, ensure_ascii=False, indent=2)
    print(f"Captura ao vivo: {len(live_packets)} pacotes capturados")
    print(
        f"  TCP: {summary['tcp']}, UDP: {summary['udp']}, DNS: {summary['dns']}, "
        f"HTTP: {summary['http']}, Outros: {summary['other']}"
    )
    print(f"  Bytes: {summary['total_bytes']}")
    if capture_stats is not None:
        print(f"  Perda local de captura: kernel={capture_stats['dropped_by_kernel']} "
              f"interface={capture_stats['dropped_by_interface']}")
    for warning in capture_warnings:
        print(f"  Aviso: {warning}")
    if output_file:
        print(f"  PCAP salvo: {output_file}")
        print(f"  Manifesto: {manifest_file}")
    return 0


_COMMANDS: dict[str, Callable[[argparse.Namespace, str], int]] = {
    "preprocess": run_preprocess,
    "read": _run_read, "stats": _run_stats, "flows": _run_flows, "debug": _run_debug,
    "app": _run_app, "timing": _run_timing, "timeline": _run_timeline, "export": _run_export,
    "save": _run_save, "follow": _run_follow, "bpf": _run_bpf, "live": _run_live,
    "monitor": _run_monitor, "rules": _run_rules, "dissectors": _run_dissectors,
    "config": _run_config, "interfaces": _run_interfaces, "backends": _run_backends,
}


def run_traffic(args: argparse.Namespace) -> int:
    """Encaminha para o subcomando de ``traffic``."""
    command = _COMMANDS.get(getattr(args, "traffic_command", None) or "")
    if command is None:
        return _error(f"traffic subcommand required ({', '.join(_COMMANDS)})")
    output_format = getattr(args, "format", "text")
    try:
        return command(args, output_format if output_format in ("json", "csv") else "text")
    except ConfigError as exc:
        return _error(exc)
