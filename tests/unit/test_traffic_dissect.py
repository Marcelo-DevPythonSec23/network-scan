"""Dissectors: entradas válidas, inválidas e truncadas, registro e plugins."""

import os
import random
import struct
import tempfile
import unittest
from pathlib import Path

from tests.tools.packets import (
    ACK, FIN, PSH, SERVER, Conversation, dns, dns_name, ethernet, ip, packet, udp,
)
from traffic.dissect import DissectionEngine, default_registry
from traffic.dissect.base import Binding, Dissection, Dissector
from traffic.dissect.registry import PluginError
from traffic.dissect.x509 import name_matches
from traffic.reassembly import reassemble_tcp

ROOT = Path(__file__).resolve().parents[2]


def dissect(data, linktype=1, original=None, registry=None):
    return DissectionEngine(registry).dissect(packet(0, 1.0, data, original), linktype)


def application(conversation, registry=None):
    streams = reassemble_tcp(conversation.packets).streams
    assert len(streams) == 1
    return DissectionEngine(registry).dissect_stream(streams[0])


class LinkAndNetworkTests(unittest.TestCase):
    def test_ethernet_vlan_qinq_and_llc(self):
        inner = udp(b"x", 1, 2)[14:]
        tagged = ethernet(0x88A8, struct.pack(">HHHH", 0x2005, 0x8100, 7, 0x0800) + inner)
        result = dissect(tagged)
        self.assertEqual(result.protocols, ("ethernet", "vlan", "vlan", "ipv4", "udp", "data"))
        self.assertEqual([layer.fields["id"] for layer in result.layers[1:3]], [5, 7])
        self.assertEqual(result.layers[1].fields["priority"], 1)
        llc = dissect(ethernet(3, b"\x42\x42\x03") + b"\0" * 43)
        self.assertEqual(llc.errors, [])
        self.assertTrue(dissect(b"\0" * 9).errors)

    def test_arp_request_reply_probe_and_truncation(self):
        def arp(operation, sender, target):
            return ethernet(0x0806, struct.pack(">HHBBH", 1, 0x0800, 6, 4, operation)
                            + b"\2\0\0\0\0\1" + sender + b"\0" * 6 + target)
        fields = dissect(arp(1, b"\n\0\0\1", b"\n\0\0\2")).get("arp").fields
        self.assertEqual((fields["operation"], fields["sender_ip"], fields["target_ip"]),
                         ("request", "10.0.0.1", "10.0.0.2"))
        self.assertTrue(dissect(arp(1, b"\0\0\0\0", b"\n\0\0\2")).get("arp").fields["probe"])
        self.assertTrue(dissect(arp(1, b"\n\0\0\1", b"\n\0\0\1")).get("arp").fields["gratuitous"])
        self.assertTrue(dissect(arp(2, b"\n\0\0\1", b"\n\0\0\2")[:30]).errors)

    def test_ipv4_options_checksum_and_bad_lengths(self):
        good = ip(17, struct.pack(">HHHH", 1, 2, 8, 0), options=b"\x94\x04\0\0")
        layer = dissect(good).get("ipv4")
        self.assertEqual(layer.fields["checksum"], "ok")
        self.assertEqual(layer.fields["options"][0]["name"], "router_alert")
        broken = bytearray(good)
        broken[14 + 8] ^= 1
        self.assertEqual(dissect(bytes(broken)).get("ipv4").fields["checksum"], "bad")
        short_ihl = bytearray(good)
        short_ihl[14] = 0x43
        self.assertTrue(dissect(bytes(short_ihl)).errors)
        self.assertTrue(any("excede" in error for error in dissect(good[:-4]).errors))

    def test_snaplen_cut_is_not_reported_as_malformed(self):
        frame = udp(b"x" * 100, 1, 2)
        self.assertTrue(any("snaplen" in error
                            for error in dissect(frame[:38], original=len(frame)).errors))
        self.assertTrue(any("malformado" in error for error in dissect(frame[:38]).errors))

    def test_ipv6_extension_headers_and_loop_limit(self):
        body = struct.pack(">HHHH", 5, 6, 8, 0)
        frame = ip(0, bytes([60, 0]) + b"\0" * 6 + bytes([17, 0]) + b"\0" * 6 + body,
                   "2001:db8::1", "2001:db8::2")
        result = dissect(frame)
        self.assertEqual(len(result.get("ipv6").fields["extensions"]), 2)
        self.assertEqual(result.get("udp").fields["dst_port"], 6)
        self.assertTrue(dissect(ip(0, bytes([0, 200]) + b"\0" * 6, "::1", "::1")).errors)
        nested = b""
        for _ in range(60):  # IPv4 dentro de IPv4, repetidamente
            nested = ip(4, nested)[14:]
        self.assertTrue(any("encapsuladas" in error
                            for error in dissect(ethernet(0x0800, nested)).errors))

    def test_fragments_are_reassembled_before_the_transport(self):
        whole = struct.pack(">HHHH", 9, 53, 8 + len(dns(7)), 0) + dns(7)
        cut = 16
        engine = DissectionEngine()
        first = engine.dissect(packet(0, 1.0, ip(17, whole[:cut], fragment=0x2000)))
        second = engine.dissect(packet(1, 1.1, ip(17, whole[cut:], fragment=cut // 8)))
        self.assertIsNone(first.get("udp"))
        self.assertEqual(second.get("dns").fields["id"], 7)
        self.assertEqual(second.fragment_packets, (0, 1))

    def test_icmp_error_identifies_the_original_flow(self):
        original = udp(b"abc", 1234, 4444)[14:]
        body = b"\x03\x04\0\0\0\0\x05\xdc" + original[:28]
        fields = dissect(ip(1, body)).get("icmp").fields
        self.assertEqual((fields["reason"], fields["mtu"]), ("fragmentation_needed", 1500))
        self.assertEqual((fields["original"]["dst"], fields["original"]["dst_port"]),
                         (SERVER, 4444))
        self.assertEqual(fields["checksum"], "bad")
        self.assertTrue(dissect(ip(1, b"\x08\0")).errors)

    def test_icmpv6_neighbor_discovery(self):
        target = bytes.fromhex("20010db8000000000000000000000002")
        advert = b"\x88\0\0\0\x60\0\0\0" + target + b"\x02\x01\x02\0\0\0\0\x09"
        fields = dissect(ip(58, advert, "2001:db8::2", "2001:db8::1")).get("icmpv6").fields
        self.assertEqual(fields["target"], "2001:db8::2")
        self.assertTrue(fields["solicited"] and fields["override"] and not fields["router"])
        self.assertEqual(fields["options"][0]["address"], "02:00:00:00:00:09")
        broken = dissect(ip(58, advert[:-7] + b"\0" * 7, "::2", "::1"))
        self.assertTrue(any("NDP" in error for error in broken.errors))

    def test_sctp_chunks_valid_and_invalid(self):
        head = struct.pack(">HHII", 36412, 36412, 7, 0)
        data = struct.pack(">BBHIHHI", 0, 3, 20, 100, 1, 2, 18) + b"abcd"
        fields = dissect(ip(132, head + data)).get("sctp").fields
        self.assertEqual((fields["chunks"][0]["tsn"], fields["chunks"][0]["data_length"]), (100, 4))
        self.assertTrue(dissect(ip(132, head + b"\0\0\0\1")).errors)

    def test_udp_and_tcp_reject_impossible_lengths(self):
        self.assertTrue(dissect(ip(17, struct.pack(">HHHH", 1, 2, 3, 0))).errors)
        self.assertTrue(dissect(ip(6, struct.pack(">HHIIBBHHH", 1, 2, 0, 0, 0x10, 0, 0, 0, 0))).errors)


class DnsTests(unittest.TestCase):
    def fields(self, payload):
        layer = dissect(udp(payload)).get("dns")
        return layer.fields, layer.errors

    def test_records_of_each_type(self):
        cases = {1: (b"\n\0\0\7", "10.0.0.7"), 28: (b"\0" * 15 + b"\1", "::1"),
                 5: (dns_name("x.y"), "x.y"), 16: (b"\2ab\1c", ["ab", "c"])}
        for kind, (data, expected) in cases.items():
            fields, errors = self.fields(dns(1, kind=kind, response=True, answers=[data]))
            self.assertEqual((fields["answers"][0]["data"], errors), (expected, ()))
            self.assertEqual(fields["answers"][0]["ttl"], 60)

    def test_compression_loop_and_truncation_are_errors(self):
        loop = struct.pack(">HHHHHH", 1, 0x100, 1, 0, 0, 0) + b"\xc0\x0c" + b"\0\1\0\1"
        self.assertTrue(self.fields(loop)[1])
        whole = dns(1, response=True, answers=[b"\n\0\0\7"])
        for size in range(len(whole)):
            result = dissect(udp(whole[:size])).get("dns")
            self.assertTrue(size == 0 or result.errors, size)

    def test_counts_larger_than_the_message(self):
        lying = struct.pack(">HHHHHH", 1, 0x8180, 0, 65535, 0, 0)
        self.assertTrue(self.fields(lying)[1])

    def test_tcp_messages_split_across_segments(self):
        query = dns(9, "dividido.test")
        framed = struct.pack(">H", len(query)) + query
        chat = Conversation(dport=53).open()
        for part in (framed[:1], framed[1:10], framed[10:] + framed):
            chat.client(part)
        result = application(chat.close())
        self.assertEqual(result.protocol, "dns")
        self.assertEqual([item.fields["id"] for item in result.messages], [9, 9])
        self.assertTrue(all(item.complete for item in result.messages))


class HttpTests(unittest.TestCase):
    def exchange(self, request, response, *, close=True):
        chat = Conversation().open().client(request)
        for at in range(0, len(response), 1000):
            chat.server(response[at : at + 1000])
        return application(chat.close() if close else chat)

    def test_header_split_between_segments(self):
        chat = Conversation().open().client(b"GET /a HT").client(b"TP/1.1\r\nHost: x\r").client(b"\n\r\n")
        message = application(chat).messages[0]
        self.assertEqual((message.kind, message.fields["target"], message.fields["host"]),
                         ("request", "/a", "x"))

    def test_chunked_body_with_trailer(self):
        result = self.exchange(
            b"GET / HTTP/1.1\r\nHost: x\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3;e=1\r\nabc\r\n2\r\nde\r\n0\r\nT: v\r\n\r\n")
        body = result.messages[1].fields["body"]
        self.assertEqual((body["framing"], body["length"], body["trailers"]),
                         ("chunked", 5, [["T", "v"]]))
        self.assertTrue(result.messages[1].complete)

    def test_invalid_chunk_size(self):
        result = self.exchange(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n",
                               b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nabc")
        self.assertFalse(result.messages[1].complete)
        self.assertTrue(any("chunk" in error for error in result.messages[1].errors))

    def test_short_content_length_is_incomplete(self):
        result = self.exchange(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n",
                               b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc")
        self.assertFalse(result.messages[1].complete)

    def test_head_and_304_have_no_body_despite_content_length(self):
        chat = Conversation().open()
        chat.client(b"HEAD / HTTP/1.1\r\nHost: x\r\n\r\n")
        chat.server(b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n")
        chat.client(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        chat.server(b"HTTP/1.1 304 Not Modified\r\nContent-Length: 99\r\n\r\n")
        messages = application(chat.close()).messages
        self.assertEqual([item.kind for item in messages], ["request", "response"] * 2)
        self.assertTrue(all(item.complete for item in messages))

    def test_length_and_chunked_together_are_flagged(self):
        result = self.exchange(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n"
                               b"Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
                               b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
        self.assertTrue(result.messages[0].errors)

    def test_gap_in_body_is_declared_and_parsing_resumes(self):
        chat = Conversation().open().client(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n" * 2)
        chat.add("s", PSH | ACK, b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n")
        chat.add("s", PSH | ACK, b"0123456789", lost=True)
        chat.add("s", PSH | ACK, b"0123456789")
        chat.add("s", PSH | ACK, b"HTTP/1.1 204 No Content\r\n\r\n").add("c", ACK)
        replies = [item for item in application(chat).messages if item.kind == "response"]
        self.assertEqual([item.fields["status"] for item in replies], [200, 204])
        self.assertEqual(replies[0].fields["body"]["missing_bytes"], 10)

    def test_http2_is_only_identified(self):
        chat = Conversation().open().client(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + b"\0" * 9)
        self.assertEqual(application(chat).messages[0].kind, "http2")

    def test_binary_on_port_80_is_not_called_http(self):
        result = application(Conversation().open().client(b"\x00\x01\x02\x03" * 10).close())
        self.assertEqual((result.protocol, result.source, result.expected),
                         (None, "port_mismatch", "http"))


def hello(kind, body):
    record = bytes([kind]) + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack(">H", len(record)) + record


def extension(kind, data):
    return struct.pack(">HH", kind, len(data)) + data


def client_hello(host=b"a.test", versions=(0x0304, 0x0303), ciphers=(0x1301, 0xC02F)):
    listing = b"".join(struct.pack(">H", item) for item in versions)
    names = b"\0" + struct.pack(">H", len(host)) + host
    extensions = (extension(0, struct.pack(">H", len(names)) + names)
                  + extension(43, bytes([len(listing)]) + listing))
    suites = b"".join(struct.pack(">H", item) for item in ciphers)
    return hello(1, b"\x03\x03" + b"R" * 32 + b"\0" + struct.pack(">H", len(suites)) + suites
                 + b"\1\0" + struct.pack(">H", len(extensions)) + extensions)


def server_hello(version=0x0304, cipher=0x1301):
    extensions = extension(43, struct.pack(">H", version)) if version == 0x0304 else b""
    return hello(2, struct.pack(">H", min(version, 0x0303)) + b"S" * 32 + b"\0"
                 + struct.pack(">HB", cipher, 0) + struct.pack(">H", len(extensions)) + extensions)


class TlsTests(unittest.TestCase):
    def test_offered_and_selected_are_separate(self):
        chat = Conversation(dport=9999).open().client(client_hello()).server(server_hello())
        result = application(chat)
        self.assertEqual((result.protocol, result.source), ("tls", "content"))
        first, second = result.messages
        self.assertEqual(first.fields["server_name"], "a.test")
        self.assertEqual(first.fields["offered_versions"], ["TLS 1.3", "TLS 1.2"])
        self.assertEqual((second.fields["version"], second.fields["cipher"]),
                         ("TLS 1.3", "TLS_AES_128_GCM_SHA256"))

    def test_hello_split_in_small_segments(self):
        data, chat = client_hello(), Conversation(dport=443).open()
        for at in range(0, len(data), 7):
            chat.client(data[at : at + 7])
        self.assertEqual(application(chat).messages[0].fields["server_name"], "a.test")

    def test_corrupt_handshake_is_reported_not_raised(self):
        data = bytearray(client_hello())
        data[45:47] = b"\xff\xff"  # tamanho das suítes maior que a mensagem
        result = application(Conversation(dport=443).open().client(bytes(data)))
        self.assertIsNone(result.error)
        self.assertTrue(any(item.errors for item in result.messages))

    def test_certificate_names(self):
        certificate = {"dns_names": ["*.a.test", "b.test"], "ip_addresses": ["10.0.0.1"]}
        for host, expected in (("x.a.test", True), ("a.test", False), ("y.x.a.test", False),
                               ("B.TEST", True), ("10.0.0.1", True), ("c.test", False)):
            self.assertEqual(name_matches(host, certificate), expected, host)


class Broken(Dissector):
    protocol = "broken"
    title = "defeituoso"
    bindings = (Binding("udp.port", 7777),)

    def matches(self, data):
        raise RuntimeError("heurística")

    def dissect(self, data, context):
        raise RuntimeError("defeito")


class RegistryTests(unittest.TestCase):
    def test_every_dissector_declares_its_contract(self):
        for row in default_registry().describe():
            self.assertTrue(row["title"] and row["fields"], row["protocol"])
            self.assertTrue(row["bindings"] or row["heuristic"], row["protocol"])

    def test_faulty_dissector_is_contained(self):
        registry = default_registry()
        registry.register(Broken())
        result = dissect(udp(b"x", 1, 7777), registry=registry)
        self.assertIn("falha interna", result.errors[0])
        self.assertEqual(result.get("udp").errors, ())
        self.assertEqual(dissect(udp(b"abc", 1, 2), registry=registry).errors, [])

    def test_undeclared_fields_are_flagged(self):
        class Extra(Broken):
            matches = Dissector.matches

            def dissect(self, data, context):
                return Dissection({"segredo": 1}, header_length=len(data))
        registry = default_registry()
        registry.register(Extra())
        self.assertIn("não declarados", dissect(udp(b"x", 1, 7777), registry=registry).errors[0])

    def test_conflicts_decode_as_and_disable(self):
        registry = default_registry()

        class Rival(Broken):
            bindings = (Binding("udp.port", 53),)
        with self.assertRaises(PluginError):
            registry.register(Rival())
        registry.decode_as("udp.port", 7777, "dns")
        self.assertIsNotNone(dissect(udp(dns(3), 1, 7777), registry=registry).get("dns"))
        registry.disable("dns")
        self.assertIsNone(dissect(udp(dns(3)), registry=registry).get("dns"))
        for call in (lambda: registry.disable("nada"),
                     lambda: registry.decode_as("udp.port", 1, "nada"),
                     lambda: registry.decode_as("nada", 1, "dns")):
            with self.assertRaises(PluginError):
                call()

    def test_example_plugin_decodes_ntp(self):
        registry = default_registry()
        registry.load_plugin(str(ROOT / "examples/dissectors/ntp.py"))
        data = b"\x24\x02" + b"\0" * 38 + struct.pack(">Q", (2_208_988_800 + 100) << 32)
        fields = dissect(udp(data, 123, 123), registry=registry).get("ntp").fields
        self.assertEqual((fields["mode"], fields["stratum"], fields["transmit_time"]),
                         ("server", 2, 100.0))
        self.assertTrue(dissect(udp(data[:20], 123, 123), registry=registry).errors)

    def test_unsafe_or_invalid_plugins_are_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "p.py")
            for text, mode in (("def register(r): pass\n", 0o666), ("x = 1\n", 0o600),
                               ("raise SystemError('x')\n", 0o600), ("def (", 0o600)):
                Path(path).write_text(text)
                os.chmod(path, mode)
                with self.assertRaises(PluginError):
                    default_registry().load_plugin(path)
            with self.assertRaises(PluginError):
                default_registry().load_plugin(folder)


class FuzzTests(unittest.TestCase):
    """Entrada mutada nunca pode levantar exceção nem acionar a contenção de defeitos."""

    ROUNDS = int(os.environ.get("TRAFFIC_FUZZ_ROUNDS", "3000"))

    def mutate(self, generator, data):
        data = bytearray(data)
        for _ in range(generator.randint(1, 6)):
            choice = generator.random()
            if not data:
                break
            at = generator.randrange(len(data))
            if choice < 0.6:
                data[at] = generator.choice((0, 1, 0x7F, 0x80, 0xFF, generator.randrange(256)))
            elif choice < 0.8:
                del data[at : at + generator.randint(1, 20)]
            else:
                data[at:at] = generator.randbytes(generator.randint(1, 20))
        return bytes(data)

    def test_mutated_packets(self):
        generator = random.Random(20)
        seeds = [udp(dns(1, response=True, answers=[b"\n\0\0\1"] * 3)),
                 ip(1, b"\x03\x03\0\0\0\0\0\0" + udp(b"x")[14:]),
                 ip(58, b"\x86\0\0\0\x40\0\7\x08" + b"\0" * 8 + b"\x03\x04\x40\xc0" + b"\0" * 28,
                    "fe80::1", "ff02::1"),
                 ip(132, struct.pack(">HHII", 1, 2, 3, 0) + struct.pack(">BBHIHHI", 0, 3, 16, 1, 1, 1, 0)),
                 ethernet(0x0806, struct.pack(">HHBBH", 1, 0x800, 6, 4, 1) + b"\1" * 20),
                 Conversation().open().packets[0].data]
        engine = DissectionEngine()
        for number in range(self.ROUNDS):
            data = self.mutate(generator, generator.choice(seeds))
            result = engine.dissect(packet(number, number / 100, data), generator.choice((1, 1, 1, 101, 113, 276, 0)))
            self.assertNotIn("falha interna", " ".join(result.errors), data.hex())

    def test_mutated_streams(self):
        generator = random.Random(21)
        framed = struct.pack(">H", len(dns(1))) + dns(1)
        seeds = [(80, b"POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nabc",
                  b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"),
                 (443, client_hello(), server_hello() + b"\x15\x03\x03\0\2\2\x28"), (53, framed, framed)]
        for _ in range(self.ROUNDS // 5):
            port, request, response = generator.choice(seeds)
            chat = Conversation(dport=port).open()
            chat.add("c", PSH | ACK, self.mutate(generator, request), lost=generator.random() < 0.05)
            chat.add("s", PSH | ACK, self.mutate(generator, response), lost=generator.random() < 0.05)
            chat.add("c", FIN | ACK)
            self.assertIsNone(application(chat).error)


if __name__ == "__main__":
    unittest.main()
