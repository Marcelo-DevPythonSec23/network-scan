"""Remontagem TCP: cenários sintéticos com resultado conhecido."""

import io
import json
import os
import random
import socket
import struct
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from CLI.commands.traffic import run_traffic
from CLI.parser import parse_args
from traffic import native_fast
from traffic.capture import LivePacket, write_pcap
from traffic.follow import hexdump, printable, render_conversation, select_streams
from traffic.pcap import PcapPacket
from traffic.reassembly import CLIENT_TO_SERVER, SERVER_TO_CLIENT, reassemble_tcp
from traffic.segments import ExtractionStats, iter_tcp_segments, parse_tcp_options

FIN, SYN, RST, PSH, ACK = 1, 2, 4, 8, 16
CLIENT, SERVER = ("10.0.0.1", 40000), ("10.0.0.2", 80)


def checksum(data):
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack(f">{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def tcp(src, dst, seq, ack, flags, payload=b"", *, window=65535, options=b"", valid=True):
    options += b"\x01" * (-len(options) % 4)
    offset = (5 + len(options) // 4) << 4
    seq, ack = seq % 2**32, ack % 2**32

    def build(value):
        return struct.pack(">HHIIBBHHH", src[1], dst[1], seq, ack, offset, flags,
                           window, value, 0) + options + payload

    family = socket.AF_INET6 if ":" in src[0] else socket.AF_INET
    a, b = socket.inet_pton(family, src[0]), socket.inet_pton(family, dst[0])
    body = build(0)
    pseudo = a + b + (struct.pack(">HH", 6, len(body)) if family == socket.AF_INET
                      else struct.pack(">II", len(body), 6))
    value = checksum(pseudo + body)
    return build(value if valid else value ^ 0x5555)


def ipv4(src, dst, body, *, ident=1, frag=0):
    return struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(body), ident, frag, 64, 6, 0,
                       socket.inet_aton(src[0]), socket.inet_aton(dst[0])) + body


def ipv6(src, dst, body, *, next_header=6):
    return struct.pack(">IHBB", 6 << 28, len(body), next_header, 64) + socket.inet_pton(
        socket.AF_INET6, src[0]) + socket.inet_pton(socket.AF_INET6, dst[0]) + body


def ethernet(body, ethertype=0x0800):
    return b"\x02" * 12 + struct.pack(">H", ethertype) + body


def packet(index, data, timestamp=None, original_len=None):
    timestamp = index * 0.1 if timestamp is None else timestamp
    micros = round(timestamp * 1_000_000)
    return PcapPacket(index, micros // 1_000_000, micros % 1_000_000, len(data),
                      original_len or len(data), data)


class Conversation:
    """Constrói uma captura Ethernet/IPv4 com sequências relativas ao ISN."""

    def __init__(self, client_isn=1000, server_isn=5000):
        self.isn = {CLIENT: client_isn, SERVER: server_isn}
        self.frames = []

    def add(self, src, seq, ack, flags, payload=b"", timestamp=None, **options):
        dst = SERVER if src == CLIENT else CLIENT
        body = tcp(src, dst, self.isn[src] + seq, (self.isn[dst] + ack) if flags & ACK else 0,
                   flags, payload, **options)
        frame = ethernet(ipv4(src, dst, body))
        self.frames.append(packet(len(self.frames), frame.ljust(60, b"\0"), timestamp))
        return self

    def handshake(self):
        self.add(CLIENT, 0, 0, SYN)
        self.add(SERVER, 0, 1, SYN | ACK)
        return self.add(CLIENT, 1, 1, ACK)

    def close(self, client_end, server_end):
        self.add(CLIENT, client_end, server_end, FIN | ACK)
        self.add(SERVER, server_end, client_end + 1, FIN | ACK)
        return self.add(CLIENT, client_end + 1, server_end + 1, ACK)

    def streams(self, **options):
        return reassemble_tcp(self.frames, **options).streams

    def client_side(self, **options):
        return self.streams(**options)[0].directions[CLIENT_TO_SERVER]


def kinds(stream):
    return [event["kind"] for event in stream.events]


class ReassemblyTests(unittest.TestCase):
    def test_complete_conversation(self):
        talk = Conversation().handshake()
        talk.add(CLIENT, 1, 1, PSH | ACK, b"GET /")
        talk.add(SERVER, 1, 6, PSH | ACK, b"200 OK")
        talk.close(6, 7)
        stream = talk.streams()[0]
        self.assertEqual(stream.directions[CLIENT_TO_SERVER].data, b"GET /")
        self.assertEqual(stream.directions[SERVER_TO_CLIENT].data, b"200 OK")
        self.assertTrue(stream.complete)
        self.assertEqual(stream.state, "closed")
        self.assertEqual((stream.client, stream.server, stream.role_source),
                         (CLIENT, SERVER, "handshake"))
        self.assertTrue(stream.handshake["complete"])
        self.assertAlmostEqual(stream.handshake["rtt_seconds"], 0.2)
        self.assertEqual(stream.directions[CLIENT_TO_SERVER].confidence(), ("high", []))
        self.assertEqual(stream.events, [])

    def test_ethernet_padding_is_not_payload(self):
        stream = Conversation().handshake().streams()[0]
        self.assertTrue(all(d.captured_bytes == 0 for d in stream.directions.values()))

    def test_sequence_wraparound(self):
        talk = Conversation(client_isn=2**32 - 3).handshake()
        talk.add(CLIENT, 1, 1, ACK, b"ABCD").add(CLIENT, 5, 1, ACK, b"EFGH")
        talk.close(9, 1)
        side = talk.client_side()
        self.assertEqual(side.data, b"ABCDEFGH")
        self.assertTrue(side.complete)
        self.assertEqual([chunk.seq for chunk in side.chunks], [2**32 - 2, 2])

    def test_out_of_order_segments_are_reordered(self):
        talk = Conversation().handshake()
        talk.add(CLIENT, 4, 1, ACK, b"DEF", 0.3010).add(CLIENT, 1, 1, ACK, b"ABC", 0.3012)
        stream = talk.streams()[0]
        side = stream.directions[CLIENT_TO_SERVER]
        self.assertEqual(side.data, b"ABCDEF")
        self.assertEqual(side.gaps, [])
        self.assertEqual([chunk.state for chunk in side.chunks], ["out_of_order", "in_order"])
        self.assertEqual(kinds(stream), ["previous_segment_not_captured", "out_of_order"])

    def test_retransmission_adds_no_bytes(self):
        talk = Conversation().handshake()
        talk.add(CLIENT, 1, 1, ACK, b"ABC").add(CLIENT, 1, 1, ACK, b"ABC")
        stream = talk.streams()[0]
        side = stream.directions[CLIENT_TO_SERVER]
        self.assertEqual(side.data, b"ABC")
        self.assertEqual(side.retransmitted_ranges, [{"offset": 0, "length": 3, "packet_index": 4}])
        self.assertEqual(kinds(stream), ["retransmission"])

    def test_acked_data_sent_again_is_spurious(self):
        talk = Conversation().handshake()
        talk.add(CLIENT, 1, 1, ACK, b"ABC").add(SERVER, 1, 4, ACK).add(CLIENT, 1, 1, ACK, b"ABC")
        self.assertEqual(kinds(talk.streams()[0]), ["spurious_retransmission"])

    def test_partial_overlap_contributes_only_new_bytes(self):
        talk = Conversation().handshake()
        talk.add(CLIENT, 1, 1, ACK, b"ABCD").add(CLIENT, 3, 1, ACK, b"CDEF")
        side = talk.client_side()
        self.assertEqual(side.data, b"ABCDEF")
        self.assertEqual(side.partial_overlaps, 1)
        self.assertEqual(side.conflicts, [])
        self.assertEqual((side.chunks[1].offset, side.chunks[1].segment_offset), (4, 2))

    def test_conflicting_overlap_follows_policy_and_keeps_both_versions(self):
        talk = Conversation().handshake()
        talk.add(CLIENT, 1, 1, ACK, b"AAAAAA").add(CLIENT, 3, 1, ACK, b"BB")
        first, last = talk.client_side(), talk.client_side(overlap_policy="last")
        self.assertEqual(first.data, b"AAAAAA")
        self.assertEqual(last.data, b"AABBAA")
        self.assertEqual(first.conflicts[0], {
            "offset": 2, "length": 2, "kept_packet": 3, "kept_hex_preview": b"AA".hex(),
            "discarded_packet": 4, "discarded_hex_preview": b"BB".hex(),
        })
        self.assertEqual(last.conflicts[0]["kept_packet"], 4)
        self.assertEqual(first.confidence()[0], "low")

    def test_segment_spanning_several_chunks(self):
        talk = Conversation().handshake()
        talk.add(CLIENT, 2, 1, ACK, b"B").add(CLIENT, 4, 1, ACK, b"D")
        talk.add(CLIENT, 1, 1, ACK, b"ABCDE")
        side = talk.client_side()
        self.assertEqual(side.data, b"ABCDE")
        self.assertEqual([chunk.packet_index for chunk in side.chunks], [5, 3, 5, 4, 5])

    def test_gap_is_reported_and_never_filled(self):
        talk = Conversation().handshake()
        talk.add(CLIENT, 1, 1, ACK, b"ABC").add(CLIENT, 10, 1, ACK, b"JKL")
        side = talk.client_side()
        self.assertEqual(side.data, b"ABCJKL")
        self.assertEqual([gap.to_dict() for gap in side.gaps],
                         [{"offset": 3, "length": 6, "seq": 1004, "cause": "not_observed"}])
        self.assertFalse(side.complete)

    def test_acknowledged_gap_is_a_capture_loss(self):
        talk = Conversation().handshake()
        talk.add(CLIENT, 1, 1, ACK, b"ABC").add(CLIENT, 10, 1, ACK, b"JKL")
        talk.add(SERVER, 1, 13, ACK)
        self.assertEqual([gap.cause for gap in talk.client_side().gaps], ["acked_not_captured"])

    def test_sack_splits_the_gap_by_evidence(self):
        talk = Conversation().handshake()
        talk.add(CLIENT, 1, 1, ACK, b"ABC").add(CLIENT, 10, 1, ACK, b"JKL")
        sack = b"\x01\x01\x05\x0a" + struct.pack(">II", 1007, 1013)
        talk.add(SERVER, 1, 4, ACK, options=sack)
        self.assertEqual([(g.offset, g.length, g.cause) for g in talk.client_side().gaps],
                         [(3, 3, "not_observed"), (6, 3, "acked_not_captured")])

    def test_missing_head_and_tail(self):
        talk = Conversation().handshake()
        talk.add(CLIENT, 4, 1, ACK, b"DEF").close(10, 1)
        self.assertEqual([(gap.offset, gap.length) for gap in talk.client_side().gaps],
                         [(0, 3), (6, 3)])

    def test_unseen_fin_is_not_mistaken_for_missing_data(self):
        talk = Conversation().handshake()
        talk.add(CLIENT, 1, 1, ACK, b"ABC").add(SERVER, 1, 5, ACK)
        side = talk.client_side()
        self.assertEqual(side.gaps, [])
        self.assertFalse(side.complete)

    def test_midstream_capture_is_explicit(self):
        talk = Conversation().add(CLIENT, 500, 1, ACK, b"tail")
        stream = talk.streams()[0]
        side = stream.directions[CLIENT_TO_SERVER]
        self.assertEqual((stream.state, stream.role_source), ("midstream", "port_heuristic"))
        self.assertEqual((side.start_known, side.confidence()[0]), (False, "medium"))

    def test_midstream_ack_reveals_lost_leading_data(self):
        talk = Conversation().add(CLIENT, 500, 1, ACK).add(CLIENT, 600, 1, ACK, b"x")
        self.assertEqual([(g.offset, g.length) for g in talk.client_side().gaps], [(0, 100)])

    def test_port_reuse_starts_a_new_session(self):
        talk = Conversation().handshake().add(CLIENT, 1, 1, ACK, b"one").close(4, 1)
        talk.isn = {CLIENT: 900_000, SERVER: 800_000}
        talk.handshake().add(CLIENT, 1, 1, ACK, b"two").close(4, 1)
        streams = talk.streams()
        self.assertEqual([s.directions[CLIENT_TO_SERVER].data for s in streams], [b"one", b"two"])
        self.assertEqual([s.session for s in streams], [0, 1])
        self.assertEqual(streams[0].key, streams[1].key)

    def test_repeated_syn_stays_in_the_same_session(self):
        talk = Conversation().add(CLIENT, 0, 0, SYN).add(CLIENT, 0, 0, SYN)
        streams = talk.streams()
        self.assertEqual(len(streams), 1)
        self.assertEqual(streams[0].state, "syn_sent")
        self.assertEqual(kinds(streams[0]), ["retransmission"])

    def test_syn_captured_after_synack(self):
        talk = Conversation().add(SERVER, 0, 1, SYN | ACK).add(CLIENT, 0, 0, SYN)
        talk.add(CLIENT, 1, 1, ACK, b"hi")
        streams = talk.streams()
        self.assertEqual(len(streams), 1)
        self.assertEqual(streams[0].client, CLIENT)
        self.assertEqual(streams[0].directions[CLIENT_TO_SERVER].data, b"hi")

    def test_reset_payload_is_not_stream_data(self):
        talk = Conversation().handshake().add(CLIENT, 1, 1, ACK, b"abc")
        talk.add(SERVER, 1, 4, RST | ACK, b"denied")
        stream = talk.streams()[0]
        self.assertEqual(stream.state, "reset")
        self.assertEqual(stream.termination["resets"][0]["payload_len"], 6)
        self.assertEqual(stream.directions[SERVER_TO_CLIENT].data, b"")

    def test_reset_after_orderly_close_does_not_change_the_state(self):
        talk = Conversation().handshake().close(1, 1).add(SERVER, 2, 0, RST)
        stream = talk.streams()[0]
        self.assertEqual(stream.state, "closed")
        self.assertEqual(len(stream.termination["resets"]), 1)

    def test_handshake_rtt_when_syn_and_synack_are_resent(self):
        talk = Conversation()
        talk.add(CLIENT, 0, 0, SYN, timestamp=1.0).add(SERVER, 0, 1, SYN | ACK, timestamp=2.0)
        talk.add(CLIENT, 0, 0, SYN, timestamp=2.001).add(CLIENT, 1, 1, ACK, timestamp=2.004)
        handshake = talk.streams()[0].handshake
        self.assertAlmostEqual(handshake["rtt_seconds"], 0.003, places=5)
        self.assertTrue(handshake["rtt_ambiguous"])
        self.assertFalse(Conversation().handshake().streams()[0].handshake["rtt_ambiguous"])

    def test_handshake_rtt_ignores_the_lost_syn(self):
        talk = Conversation().add(CLIENT, 0, 0, SYN, timestamp=0).add(CLIENT, 0, 0, SYN, timestamp=1)
        talk.add(SERVER, 0, 1, SYN | ACK, timestamp=1.01).add(CLIENT, 1, 1, ACK, timestamp=1.02)
        self.assertAlmostEqual(talk.streams()[0].handshake["rtt_seconds"], 0.02)

    def test_half_closed(self):
        talk = Conversation().handshake().add(CLIENT, 1, 1, FIN | ACK)
        self.assertEqual(talk.streams()[0].state, "half_closed")

    def test_data_beyond_fin_lowers_confidence(self):
        talk = Conversation().handshake().add(CLIENT, 1, 1, FIN | ACK, b"abc")
        talk.add(CLIENT, 4, 1, ACK, b"evil")
        side = talk.client_side()
        self.assertTrue(side.data_after_fin)
        self.assertEqual(side.confidence()[0], "low")

    def test_keep_alive_byte_never_enters_the_stream(self):
        talk = Conversation().handshake().add(CLIENT, 1, 1, ACK, b"ABC").add(SERVER, 1, 4, ACK)
        talk.add(CLIENT, 3, 1, ACK, b"\x00").add(SERVER, 1, 4, ACK)
        stream = talk.streams()[0]
        side = stream.directions[CLIENT_TO_SERVER]
        self.assertEqual((side.data, side.conflicts), (b"ABC", []))
        self.assertEqual(kinds(stream), ["keep_alive", "keep_alive_ack"])

    def test_window_events(self):
        talk = Conversation().handshake().add(CLIENT, 1, 1, ACK, b"ABC")
        talk.add(SERVER, 1, 4, ACK, window=0).add(CLIENT, 4, 1, ACK, b"D")
        talk.add(SERVER, 1, 4, ACK, window=0).add(SERVER, 1, 4, ACK, window=500)
        found = kinds(talk.streams()[0])
        self.assertEqual([k for k in found if k in ("zero_window", "zero_window_probe",
                                                    "window_update")],
                         ["zero_window", "zero_window_probe", "zero_window", "window_update"])

    def test_scaled_window_needs_both_handshake_options(self):
        scale = b"\x03\x03\x02"
        talk = Conversation().add(CLIENT, 0, 0, SYN, options=scale)
        talk.add(SERVER, 0, 1, SYN | ACK, options=scale)
        talk.add(CLIENT, 1, 1, ACK).add(SERVER, 1, 1, ACK, window=2)
        talk.add(CLIENT, 1, 1, ACK, b"x" * 8)
        # A borda anunciada no SYN-ACK (65535) continua valendo: a janela não encolhe.
        self.assertNotIn("window_full", kinds(talk.streams()[0]))
        self.assertEqual(talk.client_side().window_scale, 2)

    def test_fast_retransmission_after_duplicate_acks(self):
        talk = Conversation().handshake()
        talk.add(CLIENT, 1, 1, ACK, b"A", 1.0).add(SERVER, 1, 2, ACK, timestamp=1.001)
        talk.add(CLIENT, 3, 1, ACK, b"CDE", 1.002)
        for step in range(3):
            talk.add(SERVER, 1, 2, ACK, timestamp=1.003 + step / 1000)
        talk.add(CLIENT, 2, 1, ACK, b"B", 1.007)
        stream = talk.streams()[0]
        self.assertEqual(stream.event_counts()["duplicate_ack"], 3)
        self.assertEqual(kinds(stream)[-1], "fast_retransmission")
        self.assertEqual(stream.directions[CLIENT_TO_SERVER].data, b"ABCDE")

    def test_snaplen_truncation_occupies_sequence_space(self):
        talk = Conversation().handshake()
        talk.add(CLIENT, 1, 1, ACK, b"A" * 100).add(CLIENT, 101, 1, ACK, b"B" * 100)
        full = len(talk.frames[3].data)
        frames = [packet(p.index, p.data[:74], original_len=full) if p.index > 2 else p
                  for p in talk.frames]
        side = reassemble_tcp(frames).streams[0].directions[CLIENT_TO_SERVER]
        self.assertEqual(side.data, b"A" * 20 + b"B" * 20)
        self.assertEqual([(g.offset, g.length, g.cause) for g in side.gaps],
                         [(20, 80, "snaplen_truncated"), (120, 80, "snaplen_truncated")])
        self.assertEqual(side.partial_overlaps, 0)

    def test_random_delivery_always_rebuilds_the_original(self):
        generator = random.Random(7)
        for round_number in range(60):
            data = generator.randbytes(400)
            talk = Conversation(client_isn=generator.randrange(2**32)).handshake()
            pieces = [(start, min(start + 23, 400)) for start in range(0, 400, 23)]
            pieces += [tuple(sorted(generator.sample(range(401), 2))) for _ in range(25)]
            generator.shuffle(pieces)
            for low, high in pieces:
                talk.add(CLIENT, 1 + low, 1, ACK, data[low:high])
            talk.close(401, 1)
            for policy in ("first", "last"):
                side = talk.client_side(overlap_policy=policy)
                self.assertEqual(side.data, data, round_number)
                self.assertTrue(side.complete)
                for chunk in side.chunks:
                    origin = talk.frames[chunk.packet_index].data[54:]
                    begin = chunk.segment_offset
                    self.assertEqual(origin[begin : begin + chunk.length], chunk.data)

    def test_invalid_policy(self):
        with self.assertRaises(ValueError):
            reassemble_tcp([], overlap_policy="newest")

    def test_endpoint_talking_to_itself(self):
        body = tcp(CLIENT, CLIENT, 1, 0, SYN)
        streams = reassemble_tcp([packet(0, ethernet(ipv4(CLIENT, CLIENT, body)))]).streams
        self.assertEqual(len(streams), 1)


class ExtractionTests(unittest.TestCase):
    def payloads(self, frames, linktype=1, **options):
        packets = [packet(i, frame) for i, frame in enumerate(frames)]
        return [segment.payload for segment in
                iter_tcp_segments(packets, linktype=linktype, **options)]

    def test_link_layers(self):
        ip = ipv4(CLIENT, SERVER, tcp(CLIENT, SERVER, 1, 0, ACK, b"data"))
        vlan = b"\x00\x05\x08\x00"
        frames = {
            1: [ethernet(ip), ethernet(vlan + ip, 0x8100),
                ethernet(b"\x00\x05\x81\x00" + vlan + ip, 0x88A8)],
            101: [ip], 0: [b"\x02\0\0\0" + ip, b"\0\0\0\x02" + ip],
            113: [b"\0" * 14 + b"\x08\x00" + ip], 276: [b"\x08\x00" + b"\0" * 18 + ip],
            147: [],
        }
        for linktype, items in frames.items():
            self.assertEqual(self.payloads(items, linktype), [b"data"] * len(items), linktype)

    def test_ipv6_extension_headers(self):
        src, dst = ("2001:db8::1", 1), ("2001:db8::2", 80)
        body = tcp(src, dst, 1, 0, ACK, b"six")
        hop = bytes([6, 0]) + b"\0" * 6
        frames = [ethernet(ipv6(src, dst, body), 0x86DD),
                  ethernet(ipv6(src, dst, hop + body, next_header=0), 0x86DD)]
        self.assertEqual(self.payloads(frames, verify_checksum=True), [b"six", b"six"])

    def test_ipv4_fragments_in_any_order(self):
        body = tcp(CLIENT, SERVER, 1, 0, ACK, bytes(range(100)))
        parts = [(0, body[:48], 0x2000), (48, body[48:96], 0x2000), (96, body[96:], 0)]
        for order in ((0, 1, 2), (2, 0, 1), (1, 2, 0)):
            frames = [ethernet(ipv4(CLIENT, SERVER, parts[i][1], frag=parts[i][2] | parts[i][0] // 8))
                      for i in order]
            stats = ExtractionStats()
            packets = [packet(i, frame) for i, frame in enumerate(frames)]
            segment, = iter_tcp_segments(packets, stats=stats)
            self.assertEqual(segment.payload, bytes(range(100)))
            self.assertEqual(segment.fragment_packets, (0, 1, 2))
            self.assertEqual((stats.fragments, stats.datagrams_reassembled), (3, 1))

    def test_incomplete_fragments_are_counted(self):
        body = tcp(CLIENT, SERVER, 1, 0, ACK, b"x" * 40)
        stats = ExtractionStats()
        frame = ethernet(ipv4(CLIENT, SERVER, body[:24], frag=0x2000))
        self.assertEqual(list(iter_tcp_segments([packet(0, frame)], stats=stats)), [])
        self.assertEqual(stats.datagrams_incomplete, 1)

    def test_checksum_verification(self):
        frames = [ethernet(ipv4(CLIENT, SERVER, tcp(CLIENT, SERVER, 1, 0, ACK, b"abc", valid=ok)))
                  for ok in (True, False)]
        packets = [packet(i, frame) for i, frame in enumerate(frames)]
        stats = ExtractionStats()
        self.assertEqual(len(list(iter_tcp_segments(packets, stats=stats,
                                                    verify_checksum=True))), 1)
        self.assertEqual(stats.checksum_failures, [1])
        self.assertEqual(len(list(iter_tcp_segments(packets))), 2)

    def test_options(self):
        raw = (b"\x02\x04\x05\xb4\x01\x03\x03\x07\x04\x02\x08\x0a" + struct.pack(">II", 7, 9)
               + b"\x05\x0a" + struct.pack(">II", 10, 20))
        options = parse_tcp_options(raw)
        self.assertEqual((options.mss, options.window_scale, options.sack_permitted,
                          options.timestamp, options.sack_blocks, options.malformed),
                         (1460, 7, True, (7, 9), ((10, 20),), False))
        for bad in (b"\x02", b"\x02\x00", b"\x02\x01", b"\x08\x0a\x00", b"\x05\x05\0\0\0"):
            self.assertTrue(parse_tcp_options(bad).malformed, bad)

    def test_random_bytes_never_raise(self):
        generator = random.Random(3)
        base = ethernet(ipv4(CLIENT, SERVER, tcp(CLIENT, SERVER, 1, 0, ACK, b"payload")))
        six = ethernet(ipv6(("::1", 1), ("::2", 2), b"\x06\x00" + b"\0" * 30, next_header=0), 0x86DD)
        packets = []
        for index in range(6000):
            data = bytearray(generator.choice((base, six)))
            for _ in range(generator.randrange(6)):
                data[generator.randrange(len(data))] = generator.randrange(256)
            packets.append(packet(index, bytes(data[: generator.randrange(len(data) + 1)])))
        for stream in reassemble_tcp(packets, use_native=False).streams:
            json.dumps(stream.to_dict(include_data=True))
            render_conversation(stream)


@unittest.skipUnless(native_fast.batch_available(), "biblioteca nativa não compilada")
class NativeEquivalenceTests(unittest.TestCase):
    def test_native_and_python_agree_on_mutated_packets(self):
        generator = random.Random(11)
        packets = []
        for index in range(20000):
            payload = generator.randbytes(generator.randrange(40))
            data = bytearray(ethernet(ipv4(CLIENT, SERVER, tcp(
                CLIENT, SERVER, generator.randrange(2**32), 5, ACK, payload,
                options=b"\x01" * (4 * generator.randrange(4))))))
            for _ in range(generator.choice((0, 0, 1, 2, 4))):
                data[generator.randrange(12, 54)] = generator.randrange(256)
            data = bytes(data[: generator.choice((len(data), generator.randrange(len(data) + 1)))])
            packets.append(packet(index, data, original_len=len(data)))
        results = []
        for native in (False, True):
            stats = ExtractionStats()
            segments = [s.as_tuple() for s in
                        iter_tcp_segments(packets, stats=stats, use_native=native)]
            summary = stats.to_dict()
            self.assertEqual(summary.pop("native_packets") > 0, native)
            results.append((segments, summary))
        self.assertEqual(results[0], results[1])
        self.assertGreater(len(results[0][0]), 5000)

    def test_verification_cannot_be_forced_with_native(self):
        with self.assertRaises(RuntimeError):
            list(iter_tcp_segments([], use_native=True, verify_checksum=True))


class FollowTests(unittest.TestCase):
    def setUp(self):
        talk = Conversation().handshake()
        talk.add(CLIENT, 1, 1, ACK, b"pass").add(CLIENT, 5, 1, ACK, b"word\x1b[31m")
        talk.add(SERVER, 1, 14, ACK, b"ok\n").close(14, 4)
        self.talk = talk

    def test_contains_matches_across_segments_without_creating_gaps(self):
        streams = self.talk.streams()
        found = select_streams(streams, self.talk.frames, contains="PASSWORD")
        self.assertEqual(len(found), 1)
        self.assertTrue(found[0].complete)
        self.assertEqual(select_streams(streams, self.talk.frames, contains="absent"), [])

    def test_selection_by_endpoint_and_protocol(self):
        streams = self.talk.streams()
        for options, count in (({"host": "10.0.0.2"}, 1), ({"host": "10.0.0.9"}, 0),
                               ({"port": 80}, 1), ({"port": 81}, 0),
                               ({"filter_expr": "tcp port=80"}, 1), ({"filter_expr": "udp"}, 0)):
            self.assertEqual(len(select_streams(streams, self.talk.frames, **options)), count)

    def test_conversation_order_and_escape_neutralization(self):
        text = render_conversation(self.talk.streams()[0])
        self.assertLess(text.index("pass"), text.index("ok"))
        self.assertNotIn("\x1b", text)
        self.assertEqual(printable(b"\x1b]0;x\x07"), ".]0;x.")

    def test_conversation_shows_gaps(self):
        talk = Conversation().handshake().add(CLIENT, 5, 1, ACK, b"late")
        self.assertIn("LACUNA: 4 bytes", render_conversation(talk.streams()[0]))

    def test_hexdump(self):
        self.assertEqual(hexdump(b"AB\x00", offset=16), "00000010  41 42 00" + " " * 39 + "  AB.")

    def run_cli(self, *arguments):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "a.pcap")
            write_pcap(path, [LivePacket(p.timestamp, p.data, 1) for p in self.talk.frames])
            args = [item.replace("DIR", folder) for item in arguments]
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                status = run_traffic(parse_args(["traffic", args[0], path, *args[1:]]))
            files = {name: open_bytes(os.path.join(folder, name)) for name in os.listdir(folder)}
        return status, out.getvalue(), err.getvalue(), files

    def test_cli_json_with_data(self):
        status, out, _, _ = self.run_cli("follow", "--view", "hex", "--format", "json")
        self.assertEqual(status, 0)
        stream = json.loads(out)["streams"][0]
        self.assertEqual(bytes.fromhex(stream["directions"]["a_to_b"]["data_hex"]),
                         b"password\x1b[31m")

    def test_cli_limit_counts_streams_not_packets(self):
        _, out, _, _ = self.run_cli("follow", "--limit", "1", "--format", "json")
        self.assertTrue(json.loads(out)["streams"][0]["complete"])
        _, out, _, _ = self.run_cli("flows", "--limit", "1", "--format", "json")
        self.assertEqual(json.loads(out)[0]["packet_count"], len(self.talk.frames))

    def test_cli_save_raw_never_overwrites(self):
        status, _, _, files = self.run_cli("follow", "--save-raw", "DIR/s")
        self.assertEqual(status, 0)
        self.assertEqual(files["s.0.client_to_server.bin"], b"password\x1b[31m")
        self.assertEqual(files["s.0.server_to_client.bin"], b"ok\n")
        with tempfile.TemporaryDirectory() as folder:
            existing = os.path.join(folder, "s.0.client_to_server.bin")
            with open(existing, "w", encoding="utf-8") as handle:
                handle.write("evidence")
            status, _, err, _ = self.run_cli("follow", "--save-raw", os.path.join(folder, "s"))
            self.assertEqual(status, 2)
            self.assertIn("error:", err)
            self.assertEqual(open_bytes(existing), b"evidence")

    def test_export_filter_does_not_create_gaps(self):
        _, out, _, _ = self.run_cli("export", "--contains", "word", "--format", "json")
        self.assertTrue(json.loads(out)["streams"][0]["complete"])


def open_bytes(path):
    with open(path, "rb") as handle:
        return handle.read()


if __name__ == "__main__":
    unittest.main()
