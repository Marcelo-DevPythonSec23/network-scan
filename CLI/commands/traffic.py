"""Handler do comando ``traffic`` (EVO-015 Etapa I)."""

from __future__ import annotations

from CLI.engine import FILE_DESCRIPTOR_ERROR
from traffic.pcap import PcapReadError
from traffic.capture import PrivilegeError
import argparse
from traffic.decoders import decode_packet
import errno
from traffic.filters import filter_by_host
from traffic.filters import filter_by_port
from traffic.filters import filter_by_protocol
from traffic.capture import is_capture_available
from traffic.pcap import read_pcap
from traffic.capture import start_live_capture
from traffic.filters import summarize_packets
import sys




def run_traffic(args: argparse.Namespace) -> int:
    """Read and analyze PCAP capture files."""
    subcommand = getattr(args, "traffic_command", None)
    output_format = getattr(args, "format", "text")

    if subcommand == "stats":
        try:
            pcap = read_pcap(args.file)
        except (OSError, PcapReadError) as exc:
            print(f"error: could not read PCAP file: {exc}", file=sys.stderr)
            return 2

        summary = summarize_packets(pcap.packets)
        if output_format == "json":
            import json

            print(json.dumps(summary, ensure_ascii=False, indent=2))
        elif output_format == "csv":
            print(
                "total_packets,tcp,udp,other,total_bytes,unique_hosts,unique_ports"
            )
            print(
                f"{summary['total_packets']},{summary['tcp']},"
                f"{summary['udp']},{summary['other']},"
                f"{summary['total_bytes']},{summary['unique_hosts']},"
                f"{summary['unique_ports']}"
            )
        else:
            print(f"Arquivo PCAP: {args.file}")
            print(f"  Pacotes: {summary['total_packets']}")
            print(f"  TCP: {summary['tcp']}")
            print(f"  UDP: {summary['udp']}")
            print(f"  Outros: {summary['other']}")
            print(f"  Bytes totais: {summary['total_bytes']}")
            print(f"  Hosts únicos: {summary['unique_hosts']}")
            print(f"  Portas únicas: {summary['unique_ports']}")
        return 0

    if subcommand == "read":
        try:
            pcap = read_pcap(args.file)
        except (OSError, PcapReadError) as exc:
            print(f"error: could not read PCAP file: {exc}", file=sys.stderr)
            return 2

        packets = list(pcap.packets)

        # Aplica filtros
        if getattr(args, "host", None):
            packets = filter_by_host(packets, args.host)
        if getattr(args, "port", None):
            packets = filter_by_port(packets, args.port)
        if getattr(args, "protocol", None):
            packets = filter_by_protocol(packets, args.protocol)

        # Limite
        limit = getattr(args, "limit", 0)
        if limit > 0:
            packets = packets[:limit]

        verbose = getattr(args, "verbose", False)

        if output_format == "json":
            import json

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
            print(
                "index,timestamp,src,dst,protocol,src_port,dst_port,length"
            )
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
            print(f"Arquivo PCAP: {args.file}")
            print(f"  Linktype: {pcap.linktype}")
            print(f"  Pacotes exibidos: {len(packets)} de {pcap.packet_count}")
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
                    for f in ("syn", "ack", "fin", "rst", "psh", "urg"):
                        if tcp.get("flags", {}).get(f):
                            flags.append(f.upper())
                    if flags:
                        info += f" [{','.join(flags)}]"
                    info += f" payload={tcp.get('payload_len',0)}B"
                elif "udp" in decoded:
                    udp = decoded["udp"]
                    info = f"UDP {udp.get('src_port','?')} -> {udp.get('dst_port','?')}"
                    info += f" payload={udp.get('payload_len',0)}B"
                elif "dns" in decoded:
                    dns = decoded["dns"]
                    info = f"DNS id={dns.get('transaction_id',0)} queries={len(dns.get('queries',[]))}"
                elif "http" in decoded:
                    http = decoded["http"]
                    info = f"HTTP {http.get('method','?')} {http.get('path','?')} {http.get('status_code','')}"

                print(
                    f"#{pkt.index} t={pkt.timestamp:.6f} "
                    f"{src} -> {dst} proto={proto} len={pkt.original_len} "
                    f"{info}"
                )
                if verbose and "http" in decoded:
                    for name, value in decoded["http"].get("headers", []):
                        print(f"    {name}: {value}")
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
                })()
                for p in live_packets
            ]
        )
        print(f"Captura ao vivo: {len(live_packets)} pacotes capturados")
        print(f"  TCP: {summary['tcp']}, UDP: {summary['udp']}, Outros: {summary['other']}")
        print(f"  Bytes: {summary['total_bytes']}")
        return 0

    # No subcommand specified: show help.
    print(
        "error: traffic subcommand required (read, stats, live)", file=sys.stderr
    )
    return 2
