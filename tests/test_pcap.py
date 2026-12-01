"""Tests for PCAP reader."""

import struct
import socket
import unittest
import tempfile
import os

from traffic.pcap import read_pcap, PcapFile, PcapPacket, PcapReadError


def _make_pcap_packet(ethertype, ip_src, ip_dst, protocol, src_port, dst_port, tcp_flags=0):
    """Constrói um quadro Ethernet+IPv4+TCP/UDP como bytes."""
    eth = b"\xaa\xbb\xcc\xdd\xee\xff" + b"\x11\x22\x33\x44\x55\x66" + struct.pack(">H", ethertype)

    version_ihl = 0x45
    total_len = 20 + (20 if protocol == 6 else 8)
    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        version_ihl, 0, total_len, 1, 0, 64, protocol, 0,
        socket.inet_aton(ip_src), socket.inet_aton(ip_dst),
    )

    if protocol == 6:  # TCP
        transport = struct.pack(
            "!HHIIBBHHH",
            src_port, dst_port, 1000, 0, (5 << 4) | 0, tcp_flags,
            65535, 0, 0,
        )
    else:  # UDP
        transport = struct.pack("!HHHH", src_port, dst_port, 8, 0)

    return eth + ip_header + transport


def _write_pcap(path, packets_data, linktype=1):
    """Escreve um arquivo PCAP simples."""
    magic = 0xA1B2C3D4
    header = struct.pack("<IHHiIII", magic, 2, 4, 0, 0, 65535, linktype)
    records = b""
    ts_sec = 1700000000
    for data in packets_data:
        records += struct.pack("<IIII", ts_sec, 0, len(data), len(data)) + data
        ts_sec += 1
    with open(path, "wb") as f:
        f.write(header + records)


class PcapReaderTests(unittest.TestCase):
    def test_read_simple_pcap(self):
        with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as f:
            path = f.name
        try:
            packets_data = [
                _make_pcap_packet(0x0800, "192.168.1.10", "192.168.1.20", 6, 12345, 80, 0x02),
                _make_pcap_packet(0x0800, "192.168.1.10", "192.168.1.20", 17, 5353, 53),
            ]
            _write_pcap(path, packets_data)

            pcap = read_pcap(path)
            self.assertEqual(pcap.linktype, 1)
            self.assertEqual(pcap.packet_count, 2)
            self.assertIsInstance(pcap.packets[0], PcapPacket)
            self.assertEqual(pcap.packets[0].index, 0)
            self.assertEqual(pcap.packets[1].index, 1)
        finally:
            os.unlink(path)

    def test_invalid_magic(self):
        with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as f:
            path = f.name
        try:
            with open(path, "wb") as f:
                f.write(b"\x00\x00\x00\x00" + b"\x00" * 20)
            with self.assertRaises(PcapReadError):
                read_pcap(path)
        finally:
            os.unlink(path)

    def test_truncated_file(self):
        with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as f:
            path = f.name
        try:
            with open(path, "wb") as f:
                f.write(b"\xa1\xb2\xc3\xd4" + b"\x00" * 10)  # menor que 24 bytes
            with self.assertRaises(PcapReadError):
                read_pcap(path)
        finally:
            os.unlink(path)


class PcapPacketTests(unittest.TestCase):
    def test_packet_timestamp(self):
        pkt = PcapPacket(
            index=0,
            timestamp_sec=1700000000,
            timestamp_usec=500000,
            captured_len=60,
            original_len=60,
            data=b"\x00" * 60,
        )
        self.assertEqual(pkt.timestamp, 1700000000.5)


class PcapFileTests(unittest.TestCase):
    def test_is_ethernet(self):
        pcap = PcapFile(
            magic=0xA1B2C3D4,
            version_major=2,
            version_minor=4,
            thiszone=0,
            sigfigs=0,
            snaplen=65535,
            linktype=1,
            packets=(),
        )
        self.assertTrue(pcap.is_ethernet)
        self.assertFalse(pcap.is_raw_ip)

    def test_is_raw_ip(self):
        pcap = PcapFile(
            magic=0xA1B2C3D4,
            version_major=2,
            version_minor=4,
            thiszone=0,
            sigfigs=0,
            snaplen=65535,
            linktype=101,
            packets=(),
        )
        self.assertFalse(pcap.is_ethernet)
        self.assertTrue(pcap.is_raw_ip)


if __name__ == "__main__":
    unittest.main()
