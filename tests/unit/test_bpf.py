"""Filtros BPF: compilação, execução, erros e integração com a CLI."""

import gc
import io
import json
import os
import struct
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from CLI.commands.traffic import run_traffic
from CLI.parser import parse_args
from tests.unit.test_tcp_reassembly import (
    ACK, CLIENT, SERVER, SYN, Conversation, ethernet, ipv4, packet, tcp,
)
from traffic import bpf
from traffic.capture import LivePacket, write_pcap
from traffic.libpcap_backend import is_available
from traffic.pcap import PcapPacket, parse_pcap_bytes, parse_pcapng_bytes


class PcapFormatTests(unittest.TestCase):
    """O filtro depende de linktype, índice e tempo corretos na leitura."""

    FRAME = ethernet(ipv4(CLIENT, SERVER, tcp(CLIENT, SERVER, 1, 0, SYN)))

    def test_all_classic_byte_orders_and_resolutions(self):
        for endian in "<>":
            for magic, fraction, expected in ((0xA1B2C3D4, 123456, 123456000),
                                              (0xA1B23C4D, 123456789, 123456789)):
                data = struct.pack(endian + "IHHiIII", magic, 2, 4, 0, 0, 65535, 1)
                data += struct.pack(endian + "IIII", 10, fraction, len(self.FRAME),
                                    len(self.FRAME)) + self.FRAME
                capture = parse_pcap_bytes(data)
                self.assertEqual(capture.linktype, 1)
                self.assertEqual(capture.packets[0].timestamp_ns, 10_000_000_000 + expected)
                self.assertEqual(capture.packets[0].timestamp_usec, 123456)

    @staticmethod
    def block(endian, kind, body):
        body += b"\0" * (-len(body) % 4)
        size = 12 + len(body)
        return struct.pack(endian + "II", kind, size) + body + struct.pack(endian + "I", size)

    def section(self, endian, interfaces, packets):
        data = self.block(endian, 0x0A0D0D0A, struct.pack(endian + "IHHq", 0x1A2B3C4D, 1, 0, -1))
        for linktype, options in interfaces:
            data += self.block(endian, 1, struct.pack(endian + "HHI", linktype, 0, 0) + options)
        for interface, ticks, frame in packets:
            data += self.block(endian, 6, struct.pack(
                endian + "IIIII", interface, ticks >> 32, ticks & 0xFFFFFFFF,
                len(frame), len(frame)) + frame)
        return data

    def test_pcapng_interfaces_sections_and_resolution(self):
        for endian in "<>":
            nano = struct.pack(endian + "HHB3x", 9, 1, 9)
            offset = struct.pack(endian + "HHq", 14, 8, 100)
            data = self.section(endian, [(1, nano), (101, offset)],
                                [(0, 5_000_000_001, self.FRAME), (1, 7, self.FRAME[14:])])
            data += self.section(endian, [(101, b"")], [(0, 9, self.FRAME[14:]), (4, 9, b"")])
            capture = parse_pcapng_bytes(data)
            self.assertEqual([(p.index, p.linktype, p.timestamp_ns) for p in capture.packets],
                             [(0, 1, 5_000_000_001), (1, 101, 100_000_007_000), (2, 101, 9000)])
            self.assertIn("interface desconhecida", capture.warnings[0])


@unittest.skipUnless(is_available(), "libpcap não instalada")
class BpfFilterTests(unittest.TestCase):
    def setUp(self):
        talk = Conversation().handshake()
        talk.add(CLIENT, 1, 1, ACK, b"GET / HTTP/1.1\r\n").close(17, 1)
        self.packets = talk.frames

    def select(self, expression, packets=None, linktype=1):
        chosen = bpf.filter_packets(self.packets if packets is None else packets,
                                    expression, linktype=linktype)
        return [item.index for item in chosen]

    def test_expressions(self):
        cases = {
            "tcp": [0, 1, 2, 3, 4, 5, 6],
            "udp": [],
            "src host 10.0.0.2": [1, 5],
            "tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn": [0],
            "tcp[tcpflags] & tcp-fin != 0": [4, 5],
            # Comprimento de dados TCP calculado a partir dos cabeçalhos.
            "(ip[2:2] - ((ip[0]&0xf)<<2) - ((tcp[12]&0xf0)>>2)) != 0": [3],
            "tcp[((tcp[12]&0xf0)>>2):4] = 0x47455420": [3],
            "greater 65": [3],
            "net 10.0.0.0/24 and not (port 80 or port 443)": [],
        }
        for expression, expected in cases.items():
            self.assertEqual(self.select(expression), expected, expression)

    def test_original_packet_objects_are_preserved(self):
        chosen = bpf.filter_packets(self.packets, "tcp[tcpflags] & tcp-fin != 0")
        self.assertIs(chosen[0], self.packets[4])

    def test_vlan_and_ipv6(self):
        plain = ipv4(CLIENT, SERVER, tcp(CLIENT, SERVER, 1, 0, ACK))
        tagged = [packet(0, ethernet(b"\x00\x05\x08\x00" + plain, 0x8100)),
                  packet(1, ethernet(plain))]
        self.assertEqual(self.select("tcp", tagged), [1])
        self.assertEqual(self.select("vlan 5 and tcp", tagged), [0])

    def test_one_program_per_linktype(self):
        raw = self.packets[0].data[14:54]
        mixed = [self.packets[0],
                 PcapPacket(1, 0, 0, len(raw), len(raw), raw, interface_id=1, linktype=101)]
        self.assertEqual(self.select("tcp port 80", mixed), [0, 1])

    def test_truncated_and_empty_packets_do_not_match(self):
        short = [packet(i, self.packets[3].data[:size]) for i, size in enumerate((0, 1, 14, 33))]
        self.assertEqual(self.select("tcp port 80", short), [])

    def test_invalid_expressions(self):
        for expression in ("tcp prt 80", "port 99999", "tcp and (", "tcp\0 or udp"):
            with self.assertRaises(bpf.BpfError, msg=expression):
                self.select(expression)
        with self.assertRaises(bpf.BpfError):
            self.select("tcp prt", packets=[])
        with self.assertRaises(bpf.BpfError):
            bpf.resolve_linktype("NOPE")

    def test_program_lifecycle(self):
        program = bpf.BpfFilter("tcp")
        self.assertTrue(program.matches(self.packets[0].data))
        program.close()
        program.close()
        with self.assertRaises(ValueError):
            program.matches(b"")
        for _ in range(500):
            bpf.BpfFilter("tcp port 80 or udp port 53")
        gc.collect()

    def test_concurrent_compile_and_match(self):
        errors = []

        def work():
            try:
                for _ in range(50):
                    assert self.select("tcp[tcpflags] & tcp-fin != 0") == [4, 5]
            except Exception as exc:  # propagado ao thread principal
                errors.append(exc)

        threads = [threading.Thread(target=work) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(errors, [])


class BpfCliTests(unittest.TestCase):
    def run_cli(self, *arguments):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            status = run_traffic(parse_args(["traffic", *arguments]))
        return status, out.getvalue(), err.getvalue()

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = os.path.join(folder.name, "a.pcap")
        talk = Conversation().handshake().close(1, 1)
        write_pcap(self.path, [LivePacket(p.timestamp, p.data, 1) for p in talk.frames])

    @unittest.skipUnless(is_available(), "libpcap não instalada")
    def test_read_keeps_file_indexes(self):
        status, out, _ = self.run_cli("read", self.path, "--bpf", "tcp[tcpflags] & tcp-fin != 0",
                                      "--format", "json")
        self.assertEqual(status, 0)
        self.assertEqual([item["index"] for item in json.loads(out)], [3, 4])

    @unittest.skipUnless(is_available(), "libpcap não instalada")
    def test_invalid_filter_is_a_configuration_error(self):
        for arguments in (("read", self.path, "--bpf", "tcp prt"), ("bpf", "tcp prt")):
            status, out, err = self.run_cli(*arguments)
            self.assertEqual((status, out), (2, ""))
            self.assertIn("filtro BPF inválido", err)

    @unittest.skipUnless(is_available(), "libpcap não instalada")
    def test_bpf_command(self):
        status, out, _ = self.run_cli("bpf", "tcp port 80", "--file", self.path,
                                      "--format", "json")
        report = json.loads(out)
        self.assertEqual((status, report["matched_packets"], report["total_packets"]), (0, 6, 6))
        self.assertEqual(report["linktype_name"], "EN10MB")
        self.assertEqual(report["instruction_count"], len(report["instructions"]))
        self.assertEqual(self.run_cli("bpf", "ip", "--linktype", "RAW")[0], 0)

    def test_missing_libpcap_is_reported(self):
        with mock.patch("traffic.bpf.load_libpcap", side_effect=OSError("ausente")):
            status, _, err = self.run_cli("read", self.path, "--bpf", "tcp")
        self.assertEqual(status, 2)
        self.assertIn("libpcap", err)


if __name__ == "__main__":
    unittest.main()
