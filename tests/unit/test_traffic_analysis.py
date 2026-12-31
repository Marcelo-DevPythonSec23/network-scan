import json
import struct
import socket
import tempfile
import os
import unittest
from argparse import Namespace
from io import StringIO
from contextlib import redirect_stdout

from CLI.commands.traffic import run_traffic
from traffic.analysis import analyze_packets
from traffic.filters import filter_by_protocol
from traffic.flows import build_flows
from traffic.pcap import PcapPacket, parse_pcapng_bytes


def _eth_ipv4_tcp(src, dst, sport, dport, seq, ack, flags, payload=b""):
    eth = b"\xaa\xbb\xcc\xdd\xee\xff" + b"\x11\x22\x33\x44\x55\x66" + struct.pack(">H", 0x0800)
    tcp_hdr = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, (5 << 4), flags, 1024, 0, 0)
    ip_total = 20 + len(tcp_hdr) + len(payload)
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, ip_total, 1, 0, 64, 6, 0,
        socket.inet_aton(src), socket.inet_aton(dst),
    )
    return eth + ip + tcp_hdr + payload


def _eth_ipv4_udp(src, dst, sport, dport, payload=b""):
    eth = b"\xaa\xbb\xcc\xdd\xee\xff" + b"\x11\x22\x33\x44\x55\x66" + struct.pack(">H", 0x0800)
    udp_hdr = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0)
    ip_total = 20 + len(udp_hdr) + len(payload)
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, ip_total, 1, 0, 64, 17, 0,
        socket.inet_aton(src), socket.inet_aton(dst),
    )
    return eth + ip + udp_hdr + payload


def _pkt(index, ts, data):
    return PcapPacket(index=index, timestamp_sec=ts, timestamp_usec=0, captured_len=len(data), original_len=len(data), data=data)


class TrafficFlowTests(unittest.TestCase):
    def test_build_flows_detects_incomplete_handshake_and_rst(self):
        packets = [
            _pkt(0, 100, _eth_ipv4_tcp("10.0.0.1", "10.0.0.2", 12345, 80, 100, 0, 0x02)),  # SYN
            _pkt(1, 101, _eth_ipv4_tcp("10.0.0.2", "10.0.0.1", 80, 12345, 200, 101, 0x14)),  # RST,ACK
        ]
        flows = build_flows(packets, linktype=1)
        self.assertEqual(len(flows), 1)
        flow = flows[0]
        self.assertEqual(flow.tcp_syn, 1)
        self.assertEqual(flow.tcp_rst, 1)
        self.assertTrue(flow.incomplete_handshake)

    def test_build_flows_detects_retransmission(self):
        payload = b"GET / HTTP/1.0\r\n\r\n"
        packets = [
            _pkt(0, 100, _eth_ipv4_tcp("10.0.0.1", "10.0.0.2", 12345, 80, 1, 0, 0x18, payload)),
            _pkt(1, 101, _eth_ipv4_tcp("10.0.0.1", "10.0.0.2", 12345, 80, 1, 0, 0x18, payload)),
        ]
        flows = build_flows(packets, linktype=1)
        self.assertEqual(flows[0].retransmissions, 1)


class TrafficAnalysisTests(unittest.TestCase):
    def test_analyze_packets_reports_dns_without_response(self):
        dns_query = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
        qname = b"\x07example\x03com\x00"
        dns_query += qname + struct.pack(">HH", 1, 1)
        packets = [
            _pkt(0, 100, _eth_ipv4_udp("10.0.0.1", "8.8.8.8", 53000, 53, dns_query)),
        ]
        report = analyze_packets(packets, linktype=1)
        titles = [f["title"] for f in report["findings"]]
        self.assertIn("Consultas DNS sem respostas observadas", titles)
        self.assertEqual(report["summary"]["dns_queries"], 1)
        self.assertEqual(report["summary"]["dns_responses"], 0)


class ProtocolFilterTests(unittest.TestCase):
    def test_filter_by_protocol_dns(self):
        dns_query = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + b"\x07example\x03com\x00" + struct.pack(">HH", 1, 1)
        packets = [
            _pkt(0, 100, _eth_ipv4_udp("10.0.0.1", "8.8.8.8", 53000, 53, dns_query)),
            _pkt(1, 101, _eth_ipv4_udp("10.0.0.1", "10.0.0.2", 9999, 9998, b"hello")),
        ]
        filtered = filter_by_protocol(packets, "dns", linktype=1)
        self.assertEqual(len(filtered), 1)
        self.assertEqual(filtered[0].index, 0)


class NativeFastTests(unittest.TestCase):
    def test_native_fast_parses_ipv4_tcp(self):
        from traffic.native_fast import is_available, parse_ipv4_tcp
        if not is_available():
            self.skipTest("native C helper not built")
        pkt = _eth_ipv4_tcp("10.0.0.1", "10.0.0.2", 12345, 80, 1, 0, 0x02, b"")
        parsed = parse_ipv4_tcp(pkt)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["src_ip"], "10.0.0.1")
        self.assertEqual(parsed["dst_port"], 80)
        self.assertEqual(parsed["tcp_flags"], 0x02)


class LibpcapBackendTests(unittest.TestCase):
    def test_libpcap_backend_reads_offline_pcap_when_available(self):
        from traffic.libpcap_backend import is_available, read_offline_packets
        if not is_available():
            self.skipTest("libpcap not available")
        with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as f:
            path = f.name
        try:
            packets_data = [_make_simple_pcap_packet(0x0800, "192.168.1.10", "192.168.1.20", 6, 12345, 80, 0x02)]
            _write_simple_pcap(path, packets_data)
            packets = read_offline_packets(path)
            self.assertEqual(len(packets), 1)
            self.assertEqual(packets[0]["original_len"], len(packets[0]["data"]))
        finally:
            os.unlink(path)


class TLSDecodeTests(unittest.TestCase):
    def test_decode_tls_clienthello_sni(self):
        from traffic.decoders import decode_tls
        # minimal-ish TLS record: type=22, ver=0301, len=...
        # Handshake: ClientHello (1) with SNI example.com
        sni = b"example.com"
        # server_name ext: list_len + type(0)+name_len+name
        name = b"\x00" + struct.pack(">H", len(sni)) + sni
        sni_list = struct.pack(">H", len(name)) + name
        ext = struct.pack(">HH", 0x0000, len(sni_list)) + sni_list
        ch = struct.pack(">H", 0x0303) + (b"\x00" * 32) + b"\x00"  # legacy_version+random+sid_len
        ch += struct.pack(">H", 2) + b"\x00\x2f"  # cipher suites len + TLS_RSA_WITH_AES_128_CBC_SHA
        ch += b"\x01\x00"  # comp methods
        ch += struct.pack(">H", len(ext)) + ext
        hs = b"\x01" + struct.pack(">I", len(ch))[1:] + ch
        rec = b"\x16" + b"\x03\x01" + struct.pack(">H", len(hs)) + hs
        meta = decode_tls(rec)
        self.assertIsNotNone(meta)
        self.assertEqual(meta.handshake_type, 1)
        self.assertEqual(meta.sni, "example.com")


class TrafficStatsTests(unittest.TestCase):
    def test_summarize_packets_includes_top_talkers_and_window(self):
        from traffic.filters import summarize_packets
        packets = [
            _pkt(0, 100, _eth_ipv4_tcp("10.0.0.1", "10.0.0.2", 12345, 80, 1, 0, 0x02)),
            _pkt(1, 101, _eth_ipv4_tcp("10.0.0.1", "10.0.0.2", 12345, 80, 2, 0, 0x10)),
            _pkt(2, 102, _eth_ipv4_udp("10.0.0.3", "8.8.8.8", 53000, 53, b"x")),
        ]
        summary = summarize_packets(packets, linktype=1)
        self.assertEqual(summary["total_packets"], 3)
        self.assertEqual(summary["top_sources"][0]["key"], "10.0.0.1")
        self.assertEqual(summary["duration_seconds"], 2.0)
        self.assertTrue(any(item["key"] == 80 for item in summary["top_ports"]))


class TrafficTimelineTests(unittest.TestCase):
    def test_build_timeline_buckets_packets(self):
        from traffic.analysis import build_timeline
        packets = [
            _pkt(0, 100.1, _eth_ipv4_tcp("10.0.0.1", "10.0.0.2", 12345, 80, 1, 0, 0x02)),
            _pkt(1, 100.8, _eth_ipv4_tcp("10.0.0.2", "10.0.0.1", 80, 12345, 1, 1, 0x12)),
            _pkt(2, 101.2, _eth_ipv4_udp("10.0.0.3", "8.8.8.8", 53000, 53, b"x")),
        ]
        timeline = build_timeline(packets, linktype=1, bucket_seconds=1)
        self.assertEqual(len(timeline), 2)
        self.assertEqual(timeline[0]["packets"], 2)
        self.assertEqual(timeline[1]["packets"], 1)

    def test_timeline_cli_json(self):
        with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as f:
            path = f.name
        try:
            packets_data = [
                _make_simple_pcap_packet(0x0800, "192.168.1.10", "192.168.1.20", 6, 12345, 80, 0x02),
            ]
            _write_simple_pcap(path, packets_data)
            args = Namespace(command="traffic", traffic_command="timeline", file=path, format="json", host=None, port=None, protocol=None, contains=None, limit=0, bucket_seconds=60)
            output = StringIO()
            with redirect_stdout(output):
                status = run_traffic(args)
            self.assertEqual(status, 0)
            self.assertIn('"buckets"', output.getvalue())
        finally:
            os.unlink(path)


class FilterExpressionTests(unittest.TestCase):
    def test_parse_filter_expression(self):
        from traffic.filters import parse_filter_expression
        parsed = parse_filter_expression("tcp host=10.0.0.1 port=80 contains=GET")
        self.assertEqual(parsed["protocol"], "tcp")
        self.assertEqual(parsed["host"], "10.0.0.1")
        self.assertEqual(parsed["port"], 80)
        self.assertEqual(parsed["contains"], "GET")

    def test_parse_filter_expression_tls(self):
        from traffic.filters import parse_filter_expression
        parsed = parse_filter_expression("tls host=1.2.3.4")
        self.assertEqual(parsed["protocol"], "tls")
        self.assertEqual(parsed["host"], "1.2.3.4")


class ContainsFilterTests(unittest.TestCase):
    def test_filter_by_contains_matches_payload(self):
        from traffic.filters import filter_by_contains
        packets = [
            _pkt(0, 100, b"hello world"),
            _pkt(1, 101, b"nothing here"),
        ]
        filtered = filter_by_contains(packets, "WORLD")
        self.assertEqual([p.index for p in filtered], [0])


class TrafficStreamTests(unittest.TestCase):
    def test_reconstruct_tcp_streams_is_traceable(self):
        from traffic.streams import reconstruct_tcp_streams
        packets = [
            _pkt(0, 100.0, _eth_ipv4_tcp("10.0.0.1", "10.0.0.2", 12345, 80, 1, 0, 0x18, b"GET /")),
            _pkt(1, 100.1, _eth_ipv4_tcp("10.0.0.1", "10.0.0.2", 12345, 80, 6, 0, 0x18, b" HTTP/1.1")),
        ]
        streams = reconstruct_tcp_streams(packets, linktype=1)
        self.assertEqual(len(streams), 1)
        self.assertIn("GET / HTTP/1.1", streams[0]["directions"]["a_to_b"]["text_preview"])
        self.assertEqual(streams[0]["directions"]["a_to_b"]["segments"][0]["packet_index"], 0)

    def test_reconstruct_tcp_streams_reports_gap(self):
        from traffic.streams import reconstruct_tcp_streams
        packets = [
            _pkt(0, 100.0, _eth_ipv4_tcp("10.0.0.1", "10.0.0.2", 12345, 80, 1, 0, 0x18, b"ABC")),
            _pkt(1, 100.1, _eth_ipv4_tcp("10.0.0.1", "10.0.0.2", 12345, 80, 10, 0, 0x18, b"DEF")),
        ]
        streams = reconstruct_tcp_streams(packets, linktype=1)
        direction = streams[0]["directions"]["a_to_b"]
        self.assertEqual(direction["gaps"], 1)
        self.assertEqual(direction["segments"][1]["gap_before"], 6)

    def test_follow_cli_json(self):
        with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as f:
            path = f.name
        try:
            packets_data = [
                _make_simple_pcap_packet(0x0800, "192.168.1.10", "192.168.1.20", 6, 12345, 80, 0x18),
            ]
            _write_simple_pcap(path, packets_data)
            args = Namespace(command="traffic", traffic_command="follow", file=path, format="json", host=None, port=None, contains=None, limit=0, flow=None)
            output = StringIO()
            with redirect_stdout(output):
                status = run_traffic(args)
            self.assertEqual(status, 0)
            self.assertIn('"streams"', output.getvalue())
        finally:
            os.unlink(path)


class TrafficCaptureSessionTests(unittest.TestCase):
    def test_list_interfaces_returns_dicts(self):
        from traffic.capture import list_interfaces
        interfaces = list_interfaces()
        self.assertIsInstance(interfaces, list)
        if interfaces:
            self.assertIn("name", interfaces[0])
            self.assertIn("state", interfaces[0])

    def test_write_pcap_creates_readable_capture(self):
        from traffic.capture import LivePacket, write_pcap
        from traffic.pcap import read_capture
        with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as f:
            path = f.name
        try:
            pkt = LivePacket(timestamp=100.0, data=b"\x00" * 60, linktype=1)
            write_pcap(path, [pkt], linktype=1)
            capture = read_capture(path)
            self.assertEqual(capture.packet_count, 1)
            self.assertEqual(capture.packets[0].captured_len, 60)
        finally:
            os.unlink(path)


class TrafficExportTests(unittest.TestCase):
    def test_export_json_includes_traceable_flows_and_findings(self):
        with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as f:
            path = f.name
        try:
            packets = [
                _make_simple_pcap_packet(0x0800, "192.168.1.10", "192.168.1.20", 6, 12345, 80, 0x02),
                _make_simple_pcap_packet(0x0800, "192.168.1.20", "192.168.1.10", 6, 80, 12345, 0x14),
            ]
            _write_simple_pcap(path, packets)
            args = Namespace(command="traffic", traffic_command="export", file=path, format="json", host=None, port=None, protocol=None, contains=None, limit=0, bucket_seconds=1)
            output = StringIO()
            with redirect_stdout(output):
                status = run_traffic(args)
            self.assertEqual(status, 0)
            payload = json.loads(output.getvalue())
            self.assertEqual(payload["report_type"], "traffic_analysis")
            self.assertIn("flows", payload)
            self.assertIn("findings", payload)
            self.assertIn("evidence_model", payload)
            self.assertTrue(payload["flows"][0]["packet_indexes"])
        finally:
            os.unlink(path)

    def test_export_json_writes_output_file(self):
        with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as f:
            path = f.name
        out = path + ".report.json"
        try:
            packets = [_make_simple_pcap_packet(0x0800, "192.168.1.10", "192.168.1.20", 6, 12345, 80, 0x02)]
            _write_simple_pcap(path, packets)
            args = Namespace(command="traffic", traffic_command="export", file=path, format="json", host=None, port=None, protocol=None, contains=None, limit=0, bucket_seconds=1, filter=None, output=out)
            output = StringIO()
            with redirect_stdout(output):
                status = run_traffic(args)
            self.assertEqual(status, 0)
            self.assertTrue(os.path.exists(out))
            payload = json.loads(open(out).read())
            self.assertEqual(payload["schema_version"], "1.0")
            self.assertIn("streams", payload)
        finally:
            os.unlink(path)
            if os.path.exists(out):
                os.unlink(out)

    def test_generate_traffic_report_csv_has_flow_and_finding_rows(self):
        from reporting.report import build_traffic_report, generate_traffic_report
        report = build_traffic_report(
            file_path="x.pcap",
            capture_format="pcap",
            summary={"total_packets": 1, "total_bytes": 10, "dns_queries": 0, "dns_responses": 0, "dns_unanswered": 0, "http_error_responses": 0},
            flows=[{"key": "tcp:1.1.1.1:1->2.2.2.2:2", "packet_count": 1, "bytes_total": 10, "retransmissions": 0, "tcp_rst": 0, "packet_indexes": [0]}],
            findings=[{"severity": "medium", "category": "tcp", "title": "x", "description": "d", "evidence": {"flow": "tcp:1.1.1.1:1->2.2.2.2:2", "packet_index": 0}}],
            timeline=[],
            warnings=[],
        )
        csv = generate_traffic_report(report, "csv")
        self.assertIn("record:finding", csv)
        self.assertIn("record:flow", csv)


class PcapngTests(unittest.TestCase):
    def _block(self, block_type, body, endian="<"):
        total = 12 + len(body)
        pad = (4 - (len(body) % 4)) % 4
        total = 12 + len(body) + pad
        return struct.pack(endian + "II", block_type, total) + body + (b"\x00" * pad) + struct.pack(endian + "I", total)

    def test_parse_minimal_pcapng(self):
        shb_body = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)
        idb_body = struct.pack("<HHI", 1, 0, 65535)
        frame = b"\x00" * 14  # minimal ethernet (not IPv4)
        epb_body = struct.pack("<IIIII", 0, 1, 2, len(frame), len(frame)) + frame
        data = self._block(0x0A0D0D0A, shb_body) + self._block(0x00000001, idb_body) + self._block(0x00000006, epb_body)
        capture = parse_pcapng_bytes(data)
        self.assertEqual(capture.format, "pcapng")
        self.assertEqual(capture.packet_count, 1)
        self.assertEqual(capture.packets[0].original_len, len(frame))


def _make_simple_pcap_packet(ethertype, ip_src, ip_dst, protocol, src_port, dst_port, tcp_flags=0):
    eth = b"\xaa\xbb\xcc\xdd\xee\xff" + b"\x11\x22\x33\x44\x55\x66" + struct.pack(">H", ethertype)
    version_ihl = 0x45
    total_len = 20 + (20 if protocol == 6 else 8)
    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        version_ihl, 0, total_len, 1, 0, 64, protocol, 0,
        socket.inet_aton(ip_src), socket.inet_aton(ip_dst),
    )
    if protocol == 6:
        transport = struct.pack("!HHIIBBHHH", src_port, dst_port, 1000, 0, (5 << 4) | 0, tcp_flags, 65535, 0, 0)
    else:
        transport = struct.pack("!HHHH", src_port, dst_port, 8, 0)
    return eth + ip_header + transport


def _write_simple_pcap(path, packets_data, linktype=1):
    header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype)
    records = b""
    ts_sec = 1700000000
    for data in packets_data:
        records += struct.pack("<IIII", ts_sec, 0, len(data), len(data)) + data
        ts_sec += 1
    with open(path, "wb") as f:
        f.write(header + records)


class TrafficCliTests(unittest.TestCase):
    def _make_pcap(self, path):
        packets_data = [
            _make_simple_pcap_packet(0x0800, "192.168.1.10", "192.168.1.20", 6, 12345, 80, 0x02),
            _make_simple_pcap_packet(0x0800, "192.168.1.20", "192.168.1.10", 6, 80, 12345, 0x14),
        ]
        _write_simple_pcap(path, packets_data)

    def test_traffic_flows_command_json(self):
        with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as f:
            path = f.name
        try:
            self._make_pcap(path)
            args = Namespace(command="traffic", traffic_command="flows", file=path, format="json", host=None, port=None, protocol=None, limit=0)
            output = StringIO()
            with redirect_stdout(output):
                status = run_traffic(args)
            self.assertEqual(status, 0)
            self.assertIn('"protocol": "tcp"', output.getvalue())
        finally:
            os.unlink(path)

    def test_traffic_debug_command_text(self):
        with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as f:
            path = f.name
        try:
            self._make_pcap(path)
            args = Namespace(command="traffic", traffic_command="debug", file=path, format="text", host=None, port=None, protocol=None, limit=0)
            output = StringIO()
            with redirect_stdout(output):
                status = run_traffic(args)
            self.assertEqual(status, 0)
            self.assertIn("Diagnóstico de tráfego", output.getvalue())
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()
