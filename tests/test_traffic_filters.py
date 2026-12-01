"""Tests for traffic filters."""

import struct
import socket
import unittest

from traffic.pcap import PcapPacket
from traffic.filters import (
    filter_by_host,
    filter_by_port,
    filter_by_protocol,
    filter_by_timestamp,
    summarize_packets,
)


def _make_pcap_packet(ethertype, ip_src, ip_dst, protocol, src_port, dst_port):
    eth = b"\xaa\xbb\xcc\xdd\xee\xff" + b"\x11\x22\x33\x44\x55\x66" + struct.pack(">H", ethertype)
    version_ihl = 0x45
    total_len = 20 + (20 if protocol == 6 else 8)
    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        version_ihl, 0, total_len, 1, 0, 64, protocol, 0,
        socket.inet_aton(ip_src), socket.inet_aton(ip_dst),
    )
    if protocol == 6:
        transport = struct.pack("!HHIIBBHHH", src_port, dst_port, 1000, 0, (5 << 4) | 0, 0x02, 65535, 0, 0)
    else:
        transport = struct.pack("!HHHH", src_port, dst_port, 8, 0)
    data = eth + ip_header + transport
    return PcapPacket(
        index=0,
        timestamp_sec=1700000000,
        timestamp_usec=0,
        captured_len=len(data),
        original_len=len(data),
        data=data,
    )


class FilterByHostTests(unittest.TestCase):
    def test_filter_by_host(self):
        packets = [
            _make_pcap_packet(0x0800, "192.168.1.10", "192.168.1.20", 6, 12345, 80),
            _make_pcap_packet(0x0800, "10.0.0.1", "10.0.0.2", 6, 12345, 80),
            _make_pcap_packet(0x0800, "192.168.1.20", "192.168.1.10", 17, 5353, 53),
        ]
        result = filter_by_host(packets, "192.168.1.10")
        self.assertEqual(len(result), 2)

    def test_filter_by_host_no_match(self):
        packets = [
            _make_pcap_packet(0x0800, "10.0.0.1", "10.0.0.2", 6, 12345, 80),
        ]
        result = filter_by_host(packets, "192.168.1.99")
        self.assertEqual(len(result), 0)


class FilterByPortTests(unittest.TestCase):
    def test_filter_by_port(self):
        packets = [
            _make_pcap_packet(0x0800, "10.0.0.1", "10.0.0.2", 6, 12345, 80),
            _make_pcap_packet(0x0800, "10.0.0.1", "10.0.0.2", 17, 5353, 53),
        ]
        result = filter_by_port(packets, 80)
        self.assertEqual(len(result), 1)
        result = filter_by_port(packets, 53)
        self.assertEqual(len(result), 1)


class FilterByProtocolTests(unittest.TestCase):
    def test_filter_by_tcp(self):
        packets = [
            _make_pcap_packet(0x0800, "10.0.0.1", "10.0.0.2", 6, 12345, 80),
            _make_pcap_packet(0x0800, "10.0.0.1", "10.0.0.2", 17, 5353, 53),
        ]
        result = filter_by_protocol(packets, "tcp")
        self.assertEqual(len(result), 1)
        result = filter_by_protocol(packets, "udp")
        self.assertEqual(len(result), 1)


class FilterByTimestampTests(unittest.TestCase):
    def _make_pkt(self, ts_sec):
        pkt = _make_pcap_packet(0x0800, "10.0.0.1", "10.0.0.2", 6, 12345, 80)
        return PcapPacket(
            index=pkt.index,
            timestamp_sec=ts_sec,
            timestamp_usec=pkt.timestamp_usec,
            captured_len=pkt.captured_len,
            original_len=pkt.original_len,
            data=pkt.data,
        )

    def test_filter_by_timestamp(self):
        pkt1 = self._make_pkt(1700000000)
        pkt2 = self._make_pkt(1700000010)

        result = filter_by_timestamp([pkt1, pkt2], since=1700000005)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].timestamp_sec, 1700000010)

        result = filter_by_timestamp([pkt1, pkt2], until=1700000005)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].timestamp_sec, 1700000000)


class SummarizePacketsTests(unittest.TestCase):
    def test_summarize(self):
        packets = [
            _make_pcap_packet(0x0800, "10.0.0.1", "10.0.0.2", 6, 12345, 80),
            _make_pcap_packet(0x0800, "10.0.0.1", "10.0.0.3", 17, 5353, 53),
        ]
        summary = summarize_packets(packets)
        self.assertEqual(summary["total_packets"], 2)
        self.assertEqual(summary["tcp"], 1)
        self.assertEqual(summary["udp"], 1)
        self.assertEqual(summary["unique_hosts"], 3)
        self.assertEqual(summary["unique_ports"], 4)


if __name__ == "__main__":
    unittest.main()
