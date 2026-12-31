"""Cada regra de diagnóstico tem um caso que a aciona e outro parecido que não."""

import json
import struct
import unittest
from pathlib import Path

from tests.tools.packets import (
    ACK, CLIENT, FIN, PSH, RST, SERVER, SYN, Conversation, dns, ethernet, ip, packet, renumber, udp,
)
from tests.unit.test_traffic_dissect import client_hello, server_hello
from traffic.analysis import TrafficAnalyzer, analyze_capture, event_timeline
from traffic.config import parse_config
from traffic.diagnostics import RULES
from traffic.flows import aggregate_flows, build_flows
from traffic.pcap import read_capture
from traffic.timing import distribution

APP = Path(__file__).resolve().parents[1] / "fixtures" / "app_traffic.pcap"
GET = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"
OK = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"


def chat(**options):
    return Conversation(**options).open()


def dns_pair(query=None, reply=None, *, delay=0.01, tail=20.0):
    rows = [packet(0, 1000, udp(query or dns(1)))]
    if reply is not None:
        rows.append(packet(1, 1000 + delay, udp(reply, 53, 40000, SERVER, CLIENT)))
    # Um pacote posterior mostra que a captura continuou.
    return rows + [packet(2, 1000 + tail, udp(b"x", 1, 2))]


def http(response, request=GET):
    return chat().client(request).server(response).close().packets


def arp(operation, sender, target, mac=b"\2\0\0\0\0\1"):
    return ethernet(0x0806, struct.pack(">HHBBH", 1, 0x0800, 6, 4, operation) + mac
                    + bytes([10, 0, 0, sender]) + b"\0" * 6 + bytes([10, 0, 0, target]))


def advert(mac):
    return ip(58, b"\x88\0\0\0\x60\0\0\0" + b"\0" * 15 + b"\2" + b"\x02\x01" + mac, "::2", "::1")


def arps(*frames):
    return [packet(index, 1000 + index, frame) for index, frame in enumerate(frames)]


def icmp(kind, code):
    return [packet(0, 1000, ip(1, bytes([kind, code]) + b"\0" * 6 + udp(b"x", 1, 9)[14:]))]


def tls(second=None, *, tail=b"", step=0.01):
    talk = Conversation(dport=443, step=step).open().client(client_hello())
    if second:
        talk.server(second)
    if tail:
        talk.client(tail)
    return talk.close().packets


def sealed(size, kind=0x17):
    return bytes([kind, 3, 3]) + struct.pack(">H", size) + b"\x99" * size


DONE = sealed(53)  # Finished cifrado do cliente em TLS 1.3
FIXTURE = object()
WINDOW = b"w" * 1000


def retransmitted(times):
    talk = chat().client(b"abc")
    for _ in range(times):
        talk.add("c", PSH | ACK, b"abc", seq=1001).add("s", ACK)
    return talk.close().packets


def reordered(swap):
    talk = chat()
    first, second = (1004, b"def"), (1001, b"abc")
    for seq, data in ((first, second) if swap else (second, first)):
        talk.add("c", PSH | ACK, data, seq=seq)
        talk.time -= talk.step * 0.9
    talk.seq["c"] = 1007
    return talk.add("s", ACK).close().packets


def duplicate_acks(count):
    talk = chat().client(b"a")
    talk.add("c", PSH | ACK, b"b", lost=True)
    for _ in range(count):
        talk.add("c", PSH | ACK, b"c").add("s", ACK, ack=1002)
    return talk.packets


def loss(acked):
    talk = chat().add("c", PSH | ACK, b"abc", lost=True).add("c", PSH | ACK, b"def")
    return talk.add("s", ACK, ack=None if acked else 1001).packets


def window(size, payload):
    # A borda da janela nunca recua: o limite precisa valer desde o SYN-ACK.
    talk = Conversation().add("c", SYN).add("s", SYN | ACK, window=size).add("c", ACK)
    talk.add("c", PSH | ACK, payload)
    return talk.add("s", ACK).close().packets


# regra: (pacotes que acionam, pacotes parecidos que não acionam)
CASES = {
    "tcp.no_syn_ack": (Conversation().add("c", SYN).add("c", SYN, seq=1000).packets, chat().packets),
    "tcp.handshake_unfinished": (Conversation().add("c", SYN).add("s", SYN | ACK).packets,
                                 chat().packets),
    "tcp.connection_refused": (Conversation().add("c", SYN).add("s", RST | ACK, seq=0).packets,
                               chat().add("s", RST | ACK).packets),
    "tcp.reset": (chat().client(b"a").add("s", RST | ACK).packets, chat().client(b"a").close().packets),
    "tcp.retransmission": (retransmitted(1), retransmitted(0)),
    "tcp.out_of_order": (reordered(True), reordered(False)),
    "tcp.duplicate_acks": (duplicate_acks(5), duplicate_acks(1)),
    "tcp.zero_window": (chat().client(b"a").add("s", ACK, window=0).packets, chat().client(b"a").packets),
    "tcp.window_exhausted": (window(1000, WINDOW), window(5000, WINDOW)),
    "tcp.out_of_window": (
        chat().client(b"a").add("c", PSH | ACK, b"z", seq=1000 + 500_000).packets,
        chat().client(b"a").add("c", PSH | ACK, b"z").packets),
    "tcp.capture_loss": (loss(True), loss(False)),
    "tcp.missing_segments": (loss(False), loss(True)),
    "tcp.overlap_conflict": (chat().client(b"abc").add("c", PSH | ACK, b"aXc", seq=1001).packets,
                             retransmitted(1)),
    "tcp.incomplete_termination": (chat().add("c", FIN | ACK).packets, chat().close().packets),
    "tcp.one_way": (Conversation().add("c", ACK, b"a").add("c", ACK, b"b").packets,
                    chat().client(b"a").packets),
    "tcp.slow_handshake": (chat(step=1.5).packets, chat().packets),
    "dns.no_response": (dns_pair(), dns_pair(reply=dns(1, response=True))),
    "dns.slow": (dns_pair(reply=dns(1, response=True), delay=2), dns_pair(reply=dns(1, response=True))),
    "dns.nxdomain": (dns_pair(reply=dns(1, response=True, code=3)), dns_pair(reply=dns(1, response=True))),
    "dns.servfail": (dns_pair(reply=dns(1, response=True, code=2)),
                     dns_pair(reply=dns(1, response=True, code=3))),
    "dns.refused": (dns_pair(reply=dns(1, response=True, code=5)),
                    dns_pair(reply=dns(1, response=True, code=2))),
    "dns.id_mismatch": (dns_pair(reply=dns(2, response=True)), dns_pair(reply=dns(1, response=True))),
    "dns.repeated": ([packet(index, 1000 + index, udp(dns(1))) for index in range(3)],
                     [packet(index, 1000 + index, udp(dns(index))) for index in range(3)]),
    "dns.inconsistent": tuple(renumber(
        dns_pair(reply=dns(1, response=True, answers=[b"\n\0\0\1"])),
        [packet(0, 1001, udp(dns(2))), packet(1, 1001.1, udp(
            dns(2, response=True, answers=[b"\n\0\0" + last]), 53, 40000, SERVER, CLIENT))])
        for last in (b"\2", b"\1")),
    "dns.truncated": (dns_pair(reply=dns(1, response=True, truncated=True)),
                      dns_pair(reply=dns(1, response=True))),
    "dns.tcp_fallback": tuple(renumber(
        dns_pair(reply=dns(1, response=True, truncated=cut)),
        Conversation(dport=53, start=1001).open().client(
            struct.pack(">H", len(dns(2))) + dns(2)).close().packets) for cut in (True, False)),
    "dns.malformed": (dns_pair(dns(1)[:-3]), dns_pair()),
    "http.client_error": (http(OK.replace(b"200 OK", b"404 No")), http(OK)),
    "http.server_error": (http(OK.replace(b"200 OK", b"500 No")), http(OK.replace(b"200 OK", b"404 No"))),
    "http.no_response": (chat().client(GET).close().packets, http(OK)),
    "http.incomplete": (http(OK[:-1]), http(OK)),
    "http.malformed": (http(OK, GET.replace(b"Host: x", b"Host : x")), http(OK)),
    "http.slow": (chat(step=3).client(GET).server(OK).packets, http(OK)),
    "http.protocol_switch": (
        http(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
             GET[:-2] + b"Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n"), http(OK)),
    "tls.incomplete_handshake": (tls(), tls(second=server_hello(), tail=DONE)),
    "tls.alert": (tls(second=b"\x15\x03\x03\0\2\2\x46"), tls(second=server_hello(), tail=DONE)),
    "tls.certificate_rejected": (tls(second=server_hello(), tail=b"\x15\x03\x03\0\2\2\x30"),
                                 tls(second=server_hello(), tail=b"\x15\x03\x03\0\2\2\x46")),
    "tls.probable_rejection": (tls(second=server_hello(), tail=sealed(19)),
                               tls(second=server_hello(), tail=DONE)),
    "tls.obsolete_version": (tls(second=server_hello(0x0301, 0xC02F)),
                             tls(second=server_hello(0x0303, 0xC02F))),
    "tls.unoffered_selection": (tls(second=server_hello(cipher=0x1302)), tls(second=server_hello())),
    "tls.certificate_expired": (FIXTURE, http(OK)),
    "tls.name_mismatch": (FIXTURE, http(OK)),
    "tls.slow_handshake": (tls(second=server_hello(), tail=DONE, step=2),
                           tls(second=server_hello(), tail=DONE)),
    "app.port_mismatch": (chat().client(b"\0\1\2\3" * 9).packets, http(OK)),
    "icmp.unreachable": (icmp(3, 3), icmp(11, 0)),
    "icmp.time_exceeded": (icmp(11, 0), icmp(3, 3)),
    "icmp.packet_too_big": (icmp(3, 4), icmp(3, 3)),
    "arp.address_conflict": (arps(arp(2, 1, 2), arp(2, 1, 2, b"\2\0\0\0\0\7")),
                             arps(arp(2, 1, 2), arp(2, 1, 2))),
    "arp.no_reply": (arps(*[arp(1, 1, 9)] * 3), arps(arp(1, 1, 9), arp(1, 1, 9), arp(2, 9, 1),
                                                     arp(1, 1, 9))),
    "ndp.address_conflict": (arps(advert(b"\2\0\0\0\0\1"), advert(b"\2\0\0\0\0\2")),
                             arps(advert(b"\2\0\0\0\0\1"), advert(b"\2\0\0\0\0\1"))),
}


def rules(packets, config=None):
    if packets is FIXTURE:
        capture = read_capture(str(APP))
        packets = capture.packets
    result = analyze_capture(packets, config=config and parse_config(config))
    return {item.rule.id: item for item in result.findings}


class RuleTests(unittest.TestCase):
    def test_every_rule_has_both_cases(self):
        self.assertEqual(set(CASES), set(RULES))

    def test_positive_and_negative_cases(self):
        for rule, (positive, negative) in CASES.items():
            with self.subTest(rule=rule):
                found = rules(positive)
                self.assertIn(rule, found)
                self.assertNotIn(rule, rules(negative))
                row = found[rule].to_dict()
                json.dumps(row)
                self.assertTrue(row["packets"] and row["evidence"], rule)
                self.assertIn(row["status"], ("OBSERVATION", "INFERENCE", "HYPOTHESIS", "CONFIRMED"))
                self.assertLessEqual(row["first_seen"], row["last_seen"])

    def test_healthy_traffic_has_no_findings(self):
        self.assertEqual(rules(http(OK)), {})
        self.assertEqual(rules(dns_pair(reply=dns(1, response=True))), {})
        self.assertEqual(rules(tls(second=server_hello(), tail=DONE)), {})

    def test_capture_ending_early_lowers_confidence(self):
        early = rules(dns_pair(tail=0.5))["dns.no_response"].to_dict()
        late = rules(dns_pair())["dns.no_response"].to_dict()
        self.assertEqual((early["confidence"], late["confidence"]), ("low", "high"))
        self.assertGreater(len(early["limitations"]), len(late["limitations"]))

    def test_identifiers_are_stable(self):
        packets = CASES["tcp.reset"][0]
        self.assertEqual(rules(packets)["tcp.reset"].id, rules(packets)["tcp.reset"].id)

    def test_configuration_changes_the_result(self):
        slow = dns_pair(reply=dns(1, response=True, code=3), delay=0.5)
        self.assertNotIn("dns.slow", rules(slow))
        self.assertIn("dns.slow", rules(slow, {"diagnostics": {"thresholds": {"dns_slow": 0.4}}}))
        self.assertEqual(rules(slow, {"diagnostics": {"disabled": ["dns.nxdomain"]}}), {})
        changed = rules(slow, {"diagnostics": {"severity": {"dns.nxdomain": "high"}}})
        self.assertEqual(changed["dns.nxdomain"].severity, "high")
        self.assertEqual(rules(slow, {"diagnostics": {"minimum_severity": "medium"}}), {})


class AnalyzerTests(unittest.TestCase):
    def test_selection_does_not_create_false_findings(self):
        packets = http(OK)
        whole = analyze_capture(packets)
        partial = whole.restrict({packets[5].index})
        self.assertEqual((len(partial.http), partial.findings), (1, []))
        self.assertEqual(whole.restrict(set()).flows, [])

    def test_incremental_eviction_gives_the_same_transactions(self):
        config = parse_config({"pipeline": {"stream_linger_seconds": 1, "stream_idle_seconds": 5}})
        finished = []
        analyzer = TrafficAnalyzer(config, retain=False,
                                   on_stream=lambda stream, app: finished.append((stream.closed_by, app)))
        for round_ in range(20):
            talk = Conversation(40000 + round_, start=1000 + 10 * round_).open()
            for item in talk.client(GET).server(OK).close().packets:
                analyzer.feed(item)
            analyzer.expire()
            self.assertLessEqual(len(analyzer._reassembler._sessions), 1)
        analyzer.finish()
        self.assertEqual(len(finished), 20)
        self.assertTrue(all(len(app.messages) == 2 for _, app in finished))
        self.assertEqual(analyzer.result.counters["http_transactions"], 20)
        self.assertEqual((analyzer.result.http, analyzer.result.streams), ([], []))

    def test_memory_limit_closes_the_largest_stream(self):
        reasons = []
        analyzer = TrafficAnalyzer(retain=False, on_stream=lambda stream, _: reasons.append(stream.closed_by))
        talk = Conversation(dport=9999).open()
        for _ in range(50):
            talk.client(b"x" * 1000)
        for item in talk.packets:
            analyzer.feed(item)
        analyzer.expire(max_bytes=10_000)
        self.assertEqual((reasons, analyzer.buffered_bytes), (["memory_limit"], 0))

    def test_flows_for_both_ip_versions_and_direction(self):
        packets = renumber(http(OK), Conversation(src="2001:db8::1", dst="2001:db8::2").open()
                           .client(GET).server(OK).close().packets, dns_pair())
        flows = {(flow.protocol, ":" in flow.src_ip): flow for flow in analyze_capture(packets).flows}
        flow = flows[("tcp", True)]
        self.assertEqual((flow.initiator, flow.state, flow.application, flow.reconstruction),
                         (("2001:db8::1", 40000), "closed", "http", "complete"))
        self.assertEqual(flow.packets_a_to_b + flow.packets_b_to_a, flow.packet_count)
        self.assertEqual(flow.bytes_a_to_b + flow.bytes_b_to_a, flow.bytes_total)

    def test_idle_periods_and_bursts(self):
        config = parse_config({"timing": {"idle_seconds": 2, "burst_gap_seconds": 0.01,
                                          "burst_min_packets": 10}})
        times = [1000 + index / 1000 for index in range(20)] + [1010.0]
        flow = analyze_capture([packet(i, t, udp(b"x", 5, 6)) for i, t in enumerate(times)],
                               config=config).flows[0]
        self.assertEqual([row["packets"] for row in flow.bursts], [20])
        self.assertAlmostEqual(flow.idle_periods[0]["seconds"], 9.981, places=3)

    def test_aggregations_preserve_totals(self):
        flows = analyze_capture(renumber(http(OK), dns_pair())).flows
        total = sum(flow.bytes_total for flow in flows)
        for by in ("port", "protocol", "service", "application", "direction", "interval"):
            self.assertEqual(sum(row["bytes"] for row in aggregate_flows(flows, by)), total, by)
        with self.assertRaises(ValueError):
            aggregate_flows(flows, "nada")

    def test_port_reuse_is_one_flow_with_two_sessions(self):
        again = Conversation(start=1100)
        again.seq = {"c": 900_000, "s": 700_000}
        flow = analyze_capture(renumber(http(OK), again.open().close().packets)).flows[0]
        self.assertEqual(flow.sessions, 2)
        self.assertEqual(build_flows(http(OK))[0].packet_count, len(http(OK)))

    def test_event_timeline_is_ordered(self):
        events = event_timeline(analyze_capture(http(OK.replace(b"200 OK", b"500 No"))))
        self.assertEqual([row["timestamp"] for row in events],
                         sorted(row["timestamp"] for row in events))
        self.assertLessEqual({"tcp.open", "http.request", "http.response", "finding"},
                             {row["kind"] for row in events})

    def test_distribution(self):
        self.assertIsNone(distribution([None]))
        values = distribution(range(1, 101))
        self.assertEqual((values["p50"], values["p95"], values["p99"]), (50, 95, 99))
        self.assertEqual(distribution([3])["p95"], 3)

    def test_pipelined_requests_and_interim_responses(self):
        result = analyze_capture(chat().client(GET + GET.replace(b"/ ", b"/2 ")).server(
            b"HTTP/1.1 100 Continue\r\n\r\n" + OK + OK.replace(b"200", b"201")).close().packets)
        self.assertEqual([(item.request.fields["target"], item.response.fields["status"],
                           len(item.interim)) for item in result.http], [("/", 200, 1), ("/2", 201, 0)])


if __name__ == "__main__":
    unittest.main()
