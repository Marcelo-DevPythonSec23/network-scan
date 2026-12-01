"""Tests for protocol decoders."""

import socket
import struct
import unittest

from traffic.decoders import (
    decode_ethernet,
    decode_ipv4,
    decode_tcp,
    decode_udp,
    decode_dns,
    decode_http,
    decode_packet,
    EthernetFrame,
    IPv4Packet,
    TCPSegment,
    UDPDatagram,
    DNSQuery,
    HTTPMessage,
)


def _make_ipv4_packet(src_ip, dst_ip, proto=6, total_len=40):
    version_ihl = 0x45
    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        version_ihl, 0, total_len, 1, 0, 64, proto, 0,
        socket.inet_aton(src_ip), socket.inet_aton(dst_ip),
    )
    return ip_header


class EthernetDecoderTests(unittest.TestCase):
    def test_decode_ethernet(self):
        dst = b"\xaa\xbb\xcc\xdd\xee\xff"
        src = b"\x11\x22\x33\x44\x55\x66"
        ethertype = 0x0800
        payload = b"\x00" * 10
        data = dst + src + struct.pack(">H", ethertype) + payload

        frame = decode_ethernet(data)
        self.assertEqual(frame.dst_mac, "aa:bb:cc:dd:ee:ff")
        self.assertEqual(frame.src_mac, "11:22:33:44:55:66")
        self.assertEqual(frame.ethertype, 0x0800)
        self.assertEqual(frame.payload, payload)
        self.assertTrue(frame.is_ipv4)


class IPv4DecoderTests(unittest.TestCase):
    def test_decode_ipv4(self):
        data = _make_ipv4_packet("192.168.1.10", "192.168.1.20", proto=6)
        packet = decode_ipv4(data)
        self.assertEqual(packet.version, 4)
        self.assertEqual(packet.src_ip, "192.168.1.10")
        self.assertEqual(packet.dst_ip, "192.168.1.20")
        self.assertEqual(packet.protocol, 6)
        self.assertEqual(packet.ttl, 64)
        self.assertTrue(packet.is_tcp)
        self.assertFalse(packet.is_udp)


class TCPSegmentTests(unittest.TestCase):
    def test_decode_tcp(self):
        ip_header = _make_ipv4_packet("10.0.0.1", "10.0.0.2", proto=6, total_len=40)
        tcp_header = struct.pack(
            "!HHIIBBHHH",
            12345, 80, 1000, 2000, (5 << 4) | 0, 0x02, 65535, 0, 0,
        )
        data = ip_header + tcp_header
        ip = decode_ipv4(data)
        tcp = decode_tcp(ip.payload)
        self.assertEqual(tcp.src_port, 12345)
        self.assertEqual(tcp.dst_port, 80)
        self.assertEqual(tcp.seq, 1000)
        self.assertEqual(tcp.ack, 2000)
        self.assertTrue(tcp.is_syn)
        self.assertFalse(tcp.is_ack)
        self.assertFalse(tcp.is_fin)


class UDPDatagramTests(unittest.TestCase):
    def test_decode_udp(self):
        ip_header = _make_ipv4_packet("10.0.0.1", "10.0.0.2", proto=17, total_len=28)
        udp_header = struct.pack("!HHHH", 5353, 53, 8, 0)
        data = ip_header + udp_header
        ip = decode_ipv4(data)
        udp = decode_udp(ip.payload)
        self.assertEqual(udp.src_port, 5353)
        self.assertEqual(udp.dst_port, 53)
        self.assertEqual(udp.length, 8)


class DNSDecoderTests(unittest.TestCase):
    def test_decode_dns_query(self):
        # DNS query para www.example.com tipo A
        tid = 0x1234
        flags = 0x0100  # padrão query
        qname = b"\x03www\x07example\x03com\x00"
        qtype = 1  # A
        qclass = 1  # IN
        data = struct.pack(">HHHHHH", tid, flags, 1, 0, 0, 0) + qname + struct.pack(">HH", qtype, qclass)

        dns = decode_dns(data)
        self.assertEqual(dns.transaction_id, tid)
        self.assertEqual(dns.questions, 1)
        self.assertEqual(len(dns.queries), 1)
        self.assertEqual(dns.queries[0][0], "www.example.com")
        self.assertEqual(dns.queries[0][1], 1)  # A


class HTTPDecoderTests(unittest.TestCase):
    def test_decode_http_request(self):
        data = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test\r\n\r\n"
        http = decode_http(data)
        self.assertEqual(http.method, "GET")
        self.assertEqual(http.path, "/index.html")
        self.assertEqual(http.version, "HTTP/1.1")
        self.assertIsNone(http.status_code)
        self.assertEqual(dict(http.headers)["Host"], "example.com")

    def test_decode_http_response(self):
        data = b"HTTP/1.1 200 OK\r\nServer: test\r\nContent-Type: text/html\r\n\r\n"
        http = decode_http(data)
        self.assertIsNone(http.method)
        self.assertEqual(http.status_code, 200)
        self.assertEqual(http.reason, "OK")
        self.assertEqual(dict(http.headers)["Server"], "test")


class DecodePacketTests(unittest.TestCase):
    def test_decode_tcp_packet(self):
        eth = b"\xaa\xbb\xcc\xdd\xee\xff" + b"\x11\x22\x33\x44\x55\x66" + struct.pack(">H", 0x0800)
        ip = _make_ipv4_packet("192.168.1.10", "192.168.1.20", proto=6, total_len=40)
        tcp = struct.pack(
            "!HHIIBBHHH",
            12345, 80, 1000, 0, (5 << 4) | 0, 0x02, 65535, 0, 0,
        )
        data = eth + ip + tcp

        result = decode_packet(data, linktype=1)
        self.assertEqual(result["ethernet"]["src_mac"], "11:22:33:44:55:66")
        self.assertEqual(result["ipv4"]["src"], "192.168.1.10")
        self.assertEqual(result["tcp"]["src_port"], 12345)
        self.assertTrue(result["tcp"]["flags"]["syn"])

    def test_decode_udp_dns_packet(self):
        eth = b"\xaa\xbb\xcc\xdd\xee\xff" + b"\x11\x22\x33\x44\x55\x66" + struct.pack(">H", 0x0800)
        ip = _make_ipv4_packet("10.0.0.1", "10.0.0.2", proto=17, total_len=28)
        udp = struct.pack("!HHHH", 5353, 53, 8, 0)
        data = eth + ip + udp

        result = decode_packet(data, linktype=1)
        self.assertEqual(result["udp"]["src_port"], 5353)
        self.assertEqual(result["udp"]["dst_port"], 53)


if __name__ == "__main__":
    unittest.main()
