"""Handler do comando ``traffic``."""

from __future__ import annotations

import argparse
import errno
import json
import sys

from CLI.engine import FILE_DESCRIPTOR_ERROR
from typing import Literal, cast

from reporting.report import build_traffic_report, generate_traffic_report
from traffic.analysis import analyze_packets, build_timeline
from traffic.capture import PrivilegeError, is_capture_available, list_interfaces, start_live_capture, write_pcap
from traffic.decoders import decode_packet
from traffic.filters import apply_filters, summarize_packets
from traffic.flows import build_flows
from traffic.pcap import PcapReadError, read_capture
from traffic.streams import reconstruct_tcp_streams


def _load_capture(file_path: str):
    try:
        return read_capture(file_path)
    except (OSError, PcapReadError) as exc:
        print(f"error: could not read capture file: {exc}", file=sys.stderr)
        return None


def _filtered_packets(pcap, args: argparse.Namespace):
    packets = list(pcap.packets)
    packets = apply_filters(
        packets,
        host=getattr(args, "host", None),
        port=getattr(args, "port", None),
        protocol=getattr(args, "protocol", None),
        contains=getattr(args, "contains", None),
        filter_expr=getattr(args, "filter", None),
        linktype=pcap.linktype,
    )
    limit = getattr(args, "limit", 0)
    if limit and limit > 0:
        packets = packets[:limit]
    return packets


def run_traffic(args: argparse.Namespace) -> int:
    """Read and analyze PCAP/PCAPNG capture files."""
    subcommand = getattr(args, "traffic_command", None)
    raw_format = getattr(args, "format", "text")
    output_format = cast(Literal["text", "json", "csv"], raw_format if raw_format in {"text", "json", "csv"} else "text")

    if subcommand == "stats":
        pcap = _load_capture(args.file)
        if pcap is None:
            return 2
        packets = _filtered_packets(pcap, args)
        summary = summarize_packets(packets, linktype=pcap.linktype)
        summary["file"] = args.file
        summary["format"] = pcap.format
        summary["linktype"] = pcap.linktype
        summary["warnings"] = list(pcap.warnings)
        if output_format == "json":
            print(json.dumps(summary, ensure_ascii=False, indent=2))
        elif output_format == "csv":
            print(
                "total_packets,tcp,udp,other,dns,http,total_bytes,unique_hosts,unique_ports"
            )
            print(
                f"{summary['total_packets']},{summary['tcp']},"
                f"{summary['udp']},{summary['other']},{summary['dns']},{summary['http']},"
                f"{summary['total_bytes']},{summary['unique_hosts']},"
                f"{summary['unique_ports']}"
            )
        else:
            print(f"Arquivo de captura: {args.file}")
            print(f"  Formato: {pcap.format}")
            print(f"  Linktype: {pcap.linktype}")
            print(f"  Pacotes analisados: {summary['total_packets']}")
            print(f"  TCP: {summary['tcp']}")
            print(f"  UDP: {summary['udp']}")
            print(f"  DNS: {summary['dns']}")
            print(f"  HTTP: {summary['http']}")
            print(f"  Outros: {summary['other']}")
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
            for warning in pcap.warnings:
                print(f"  Aviso: {warning}")
        return 0

    if subcommand == "read":
        pcap = _load_capture(args.file)
        if pcap is None:
            return 2
        packets = _filtered_packets(pcap, args)
        verbose = getattr(args, "verbose", False)

        if output_format == "json":
            data = []
            for pkt in packets:
                decoded = decode_packet(pkt.data, pcap.linktype)
                data.append(
                    {
                        "index": pkt.index,
                        "timestamp": pkt.timestamp,
                        "captured_len": pkt.captured_len,
                        "original_len": pkt.original_len,
                        "decoded": decoded,
                    }
                )
            print(json.dumps(data, ensure_ascii=False, indent=2))
        elif output_format == "csv":
            print("index,timestamp,src,dst,protocol,src_port,dst_port,length")
            for pkt in packets:
                decoded = decode_packet(pkt.data, pcap.linktype)
                src = decoded.get("ipv4", {}).get("src", "")
                dst = decoded.get("ipv4", {}).get("dst", "")
                proto = decoded.get("ipv4", {}).get("protocol", "")
                src_port = ""
                dst_port = ""
                if "tcp" in decoded:
                    src_port = decoded["tcp"].get("src_port", "")
                    dst_port = decoded["tcp"].get("dst_port", "")
                elif "udp" in decoded:
                    src_port = decoded["udp"].get("src_port", "")
                    dst_port = decoded["udp"].get("dst_port", "")
                print(
                    f"{pkt.index},{pkt.timestamp},{src},{dst},{proto},"
                    f"{src_port},{dst_port},{pkt.original_len}"
                )
        else:
            print(f"Arquivo de captura: {args.file}")
            print(f"  Formato: {pcap.format}")
            print(f"  Linktype: {pcap.linktype}")
            print(f"  Pacotes exibidos: {len(packets)} de {pcap.packet_count}")
            for warning in pcap.warnings:
                print(f"  Aviso: {warning}")
            print()
            for pkt in packets:
                decoded = decode_packet(pkt.data, pcap.linktype)
                src = decoded.get("ipv4", {}).get("src", "?")
                dst = decoded.get("ipv4", {}).get("dst", "?")
                proto = decoded.get("ipv4", {}).get("protocol", "?")
                info = ""
                if "tcp" in decoded:
                    tcp = decoded["tcp"]
                    info = f"TCP {tcp.get('src_port','?')} -> {tcp.get('dst_port','?')}"
                    flags = []
                    for name in ("syn", "ack", "fin", "rst", "psh", "urg"):
                        if tcp.get("flags", {}).get(name):
                            flags.append(name.upper())
                    if flags:
                        info += f" [{','.join(flags)}]"
                    info += f" payload={tcp.get('payload_len',0)}B"
                elif "udp" in decoded:
                    udp = decoded["udp"]
                    info = f"UDP {udp.get('src_port','?')} -> {udp.get('dst_port','?')}"
                    info += f" payload={udp.get('payload_len',0)}B"
                if "dns" in decoded:
                    dns = decoded["dns"]
                    info += f" DNS id={dns.get('transaction_id',0)} queries={len(dns.get('queries',[]))}"
                elif "http" in decoded:
                    http = decoded["http"]
                    info += f" HTTP {http.get('method','') or ''} {http.get('path','') or ''} {http.get('status_code','') or ''}".rstrip()

                print(
                    f"#{pkt.index} t={pkt.timestamp:.6f} "
                    f"{src} -> {dst} proto={proto} len={pkt.original_len} "
                    f"{info}".rstrip()
                )
                if verbose and "http" in decoded:
                    for name, value in decoded["http"].get("headers", []):
                        print(f"    {name}: {value}")
        return 0

    if subcommand == "flows":
        pcap = _load_capture(args.file)
        if pcap is None:
            return 2
        packets = _filtered_packets(pcap, args)
        flows = build_flows(packets, linktype=pcap.linktype)
        limit = getattr(args, "limit", 0)
        if limit and limit > 0:
            flows = flows[:limit]
        if output_format == "json":
            print(json.dumps([flow.to_dict() for flow in flows], ensure_ascii=False, indent=2))
        elif output_format == "csv":
            print("protocol,src_ip,src_port,dst_ip,dst_port,packets,bytes,duration_seconds,retransmissions,resets,incomplete_handshake")
            for flow in flows:
                print(
                    f"{flow.protocol},{flow.src_ip},{flow.src_port},{flow.dst_ip},{flow.dst_port},"
                    f"{flow.packet_count},{flow.bytes_total},{flow.duration_seconds:.6f},"
                    f"{flow.retransmissions},{flow.tcp_rst},{str(flow.incomplete_handshake).lower()}"
                )
        else:
            print(f"Fluxos reconstruídos: {len(flows)}")
            for flow in flows:
                print(
                    f"- {flow.key} packets={flow.packet_count} bytes={flow.bytes_total} "
                    f"dur={flow.duration_seconds:.6f}s retrans={flow.retransmissions} "
                    f"rst={flow.tcp_rst} incomplete={str(flow.incomplete_handshake).lower()}"
                )
                print(f"  packets={flow.packet_indexes[:20]}{'...' if len(flow.packet_indexes) > 20 else ''}")
        return 0

    if subcommand == "timeline":
        pcap = _load_capture(args.file)
        if pcap is None:
            return 2
        packets = _filtered_packets(pcap, args)
        timeline = build_timeline(
            packets,
            linktype=pcap.linktype,
            bucket_seconds=getattr(args, "bucket_seconds", 1) or 1,
        )
        limit = getattr(args, "limit", 0)
        if limit and limit > 0:
            timeline = timeline[:limit]
        if output_format == "json":
            print(json.dumps({"file": args.file, "format": pcap.format, "buckets": timeline}, ensure_ascii=False, indent=2))
        elif output_format == "csv":
            print("bucket_start,packets,bytes,tcp,udp,dns,http")
            for row in timeline:
                print(f"{row['bucket_start']},{row['packets']},{row['bytes']},{row['tcp']},{row['udp']},{row['dns']},{row['http']}")
        else:
            print(f"Timeline: {args.file}")
            print(f"  Buckets: {len(timeline)} (bucket={getattr(args, 'bucket_seconds', 1) or 1}s)")
            for row in timeline:
                print(
                    f"- t={row['bucket_start']} packets={row['packets']} bytes={row['bytes']} "
                    f"tcp={row['tcp']} udp={row['udp']} dns={row['dns']} http={row['http']}"
                )
        return 0

    if subcommand == "export":
        pcap = _load_capture(args.file)
        if pcap is None:
            return 2
        packets = _filtered_packets(pcap, args)
        summary = summarize_packets(packets, linktype=pcap.linktype)
        analysis = analyze_packets(packets, linktype=pcap.linktype)
        timeline = build_timeline(packets, linktype=pcap.linktype, bucket_seconds=getattr(args, "bucket_seconds", 1) or 1)
        streams = reconstruct_tcp_streams(packets, linktype=pcap.linktype)
        flows = analysis.get("flows", [])
        findings = analysis.get("findings", [])
        limit = getattr(args, "limit", 0)
        if limit and limit > 0:
            flows = flows[:limit]
            findings = findings[:limit]
            streams = streams[:limit]
        report = build_traffic_report(
            file_path=args.file,
            capture_format=pcap.format,
            summary={**summary, **analysis.get("summary", {})},
            flows=flows,
            findings=findings,
            timeline=timeline,
            warnings=pcap.warnings,
        )
        report["streams"] = streams
        rendered = generate_traffic_report(report, output_format=output_format)
        output_path = getattr(args, "output", None)
        if output_path:
            with open(output_path, "w", encoding="utf-8") as fh:
                fh.write(rendered)
                if not rendered.endswith("\n"):
                    fh.write("\n")
            print(f"Relatório de tráfego salvo em: {output_path}")
            print(f"  Fluxos: {len(report.get('flows', []))}  Achados: {len(report.get('findings', []))}  Streams: {len(report.get('streams', []))}")
        else:
            print(rendered)
        return 0

    if subcommand == "follow":
        pcap = _load_capture(args.file)
        if pcap is None:
            return 2
        packets = _filtered_packets(pcap, args)
        streams = reconstruct_tcp_streams(packets, linktype=pcap.linktype)
        flow_key = getattr(args, "flow", None)
        if flow_key:
            streams = [s for s in streams if s.get("key") == flow_key]
        limit = getattr(args, "limit", 0)
        if limit and limit > 0:
            streams = streams[:limit]
        if output_format == "json":
            print(json.dumps({"file": args.file, "format": pcap.format, "streams": streams}, ensure_ascii=False, indent=2))
        elif output_format == "csv":
            print("flow,direction,packet_index,seq,payload_len,src,dst")
            for stream in streams:
                for direction_name in ("a_to_b", "b_to_a"):
                    for seg in stream["directions"][direction_name]["segments"]:
                        print(
                            f"{stream['key']},{direction_name},{seg['packet_index']},{seg['seq']},{seg['payload_len']},"
                            f"{seg['src_ip']}:{seg['src_port']},{seg['dst_ip']}:{seg['dst_port']}"
                        )
        else:
            print(f"TCP streams (heuristic): {args.file}")
            if not streams:
                print("  (no TCP stream payloads found for current filters)")
            for stream in streams:
                print(f"- {stream['key']} packets={len(stream.get('packet_indexes', []))}")
                for direction_name in ("a_to_b", "b_to_a"):
                    direction = stream["directions"][direction_name]
                    print(
                        f"  {direction_name}: bytes={direction['payload_len']} segments={len(direction['segments'])} "
                        f"gaps={direction.get('gaps',0)} overlaps={direction.get('overlaps',0)}"
                    )
                    if direction.get("text_preview"):
                        preview = direction['text_preview'].replace('\n', '\\n')[:200]
                        print(f"    preview: {preview}")
        return 0

    if subcommand == "debug":
        pcap = _load_capture(args.file)
        if pcap is None:
            return 2
        packets = _filtered_packets(pcap, args)
        report = analyze_packets(packets, linktype=pcap.linktype)
        report["file"] = args.file
        report["format"] = pcap.format
        report["warnings"] = list(pcap.warnings)
        findings = report["findings"]
        limit = getattr(args, "limit", 0)
        if limit and limit > 0:
            findings = findings[:limit]
            report["findings"] = findings
        if output_format == "json":
            print(json.dumps(report, ensure_ascii=False, indent=2))
        elif output_format == "csv":
            print("severity,category,title,flow,packet_index")
            for finding in findings:
                evidence = finding.get("evidence", {})
                print(
                    f"{finding.get('severity','')},{finding.get('category','')},"
                    f"{str(finding.get('title','')).replace(',', ';')},"
                    f"{str(evidence.get('flow','')).replace(',', ';')},"
                    f"{evidence.get('packet_index','')}"
                )
        else:
            print(f"Diagnóstico de tráfego: {args.file}")
            print(f"  Formato: {pcap.format}")
            print(f"  Fluxos: {report['flow_count']}")
            summary = report["summary"]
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
            for finding in findings:
                print(f"[{finding['severity'].upper()}] {finding['title']}")
                print(f"  categoria: {finding['category']}")
                print(f"  evidencia: {finding['evidence']}")
                print(f"  detalhe: {finding['description']}")
        return 0

    if subcommand == "interfaces":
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

    if subcommand == "backends":
        from traffic.libpcap_backend import is_available as libpcap_available
        from traffic.native_fast import is_available as native_fast_available
        backend_info: dict[str, dict[str, object]] = {
            "python_parser": {"available": True, "description": "Pure-Python PCAP/PCAPNG minimal parser (stdlib)"},
            "libpcap_ctypes": {"available": libpcap_available(), "description": "Optional libpcap backend via ctypes for offline PCAP reading (hybrid Python+C integration)"},
            "native_c_fast": {"available": native_fast_available(), "description": "Optional native C helper (ctypes) for fast IPv4/TCP header parsing"},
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

    if subcommand == "live":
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
                    "original_len": len(p.data),
                    "data": p.data,
                    "index": i,
                    "captured_len": len(p.data),
                })()
                for i, p in enumerate(live_packets)
            ],
            linktype=1,
        )
        output_file = getattr(args, "output", None)
        manifest_file = None
        if output_file:
            write_pcap(output_file, live_packets, linktype=1)
            manifest_file = output_file + ".manifest.json"
            manifest = {
                "session_type": "live_capture",
                "output_pcap": output_file,
                "interface": getattr(args, "interface", None),
                "timeout_seconds": getattr(args, "timeout", 10.0),
                "max_packets": getattr(args, "max_packets", 1000),
                "captured_packets": len(live_packets),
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
        if output_file:
            print(f"  PCAP salvo: {output_file}")
            print(f"  Manifesto: {manifest_file}")
        return 0

    print(
        "error: traffic subcommand required (read, stats, flows, debug, timeline, export, follow, live, interfaces, backends)",
        file=sys.stderr,
    )
    return 2
