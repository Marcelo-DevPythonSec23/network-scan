"""Validação de DNS, HTTP, TLS e fluxos contra o tshark e a verdade de campo.

``app_traffic.pcap`` foi gerado por ``tests/tools/generate_app_captures.py`` com
servidores reais; o JSON ao lado registra o que cada cliente observou.
"""

import json
import re
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

from traffic.analysis import analyze_capture
from traffic.dissect import DissectionEngine
from traffic.pcap import read_capture

ROOT = Path(__file__).resolve().parents[2]
CAPTURE = ROOT / "tests" / "fixtures" / "app_traffic.pcap"
LOSSY = ("tcp_loss_only", "tcp_lossy_ipv4", "tcp_lossy_ipv6")
TLS_PORTS = (8443, 9443, 9444, 9445, 9446, 9447)
PROBE = ROOT / "tests" / "tools" / "live_monitor_probe.py"


def tshark(display, *fields, capture=CAPTURE):
    command = ["tshark", "-r", str(capture), "-Y", display, "-T", "fields", "-E", "occurrence=a",
               "-E", "aggregator=|"]
    for port in TLS_PORTS:
        command += ["-d", f"tcp.port=={port},tls"]
    for name in fields:
        command += ["-e", name]
    output = subprocess.run(command, capture_output=True, text=True, timeout=60, check=True).stdout
    return [row.split("\t") for row in output.splitlines()]


def number(text):
    return int(text, 0)


class Loaded(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.capture = read_capture(str(CAPTURE))
        cls.result = analyze_capture(cls.capture.packets, linktype=cls.capture.linktype)
        cls.truth = json.loads((CAPTURE.parent / (CAPTURE.name + ".json")).read_text())


class GroundTruthTests(Loaded):
    def test_dns_transactions(self):
        types = {"A": 1, "AAAA": 28, "MX": 15, "TXT": 16}
        seen = {(item.ident, item.name, types.get(item.type), item.transport)
                for item in self.result.dns}
        for row in self.truth["dns"]:
            self.assertIn((row["id"], row["name"], row["type"], row["transport"]), seen)

    def test_http_bodies_match_the_hash_seen_by_the_client(self):
        found = [(item.request.fields["method"], item.request.fields["target"],
                  item.response.fields["status"], item.response.fields["body"])
                 for item in self.result.http]
        self.assertEqual(len(found), len(self.truth["http"]))
        for (method, path, status, body), row in zip(found, self.truth["http"], strict=True):
            self.assertEqual((method, path, status), (row["method"], row["path"], row["status"]))
            if row["sha256"] and row["body_bytes"]:
                self.assertEqual((body["length"], body["sha256"]), (row["body_bytes"], row["sha256"]))

    def test_tls_negotiation_matches_openssl(self):
        sessions = {}
        for item in self.result.tls:
            sessions.setdefault(int(re.search(r":(\d+)->", item.flow)[1]), []).append(item)
        for port, group in sessions.items():
            rows = [row for row in self.truth["tls"] if row["port"] == port]
            self.assertEqual(len(group), len(rows))
            for item, row in zip(group, rows, strict=True):
                self.assertEqual(item.server_name, row["host"])
                self.assertEqual(item.state == "established", row["error"] is None, row["case"])
                if row["error"] is None:
                    self.assertEqual(item.negotiated["version"].replace(" ", "v"), row["version"])
                    self.assertEqual(item.resumed, row["resumed"], row["case"])

    def test_expected_diagnostics(self):
        found = {item.rule.id for item in self.result.findings}
        self.assertLessEqual({
            "dns.nxdomain", "dns.servfail", "dns.refused", "dns.slow", "dns.no_response",
            "dns.truncated", "dns.tcp_fallback", "http.client_error", "http.server_error",
            "http.incomplete", "tls.certificate_expired", "tls.name_mismatch",
            "tls.certificate_rejected", "tls.alert", "tls.incomplete_handshake",
            "icmp.unreachable", "tcp.connection_refused"}, found)
        self.assertTrue(found.isdisjoint({
            "tcp.retransmission", "tcp.missing_segments", "tls.obsolete_version",
            "tls.unoffered_selection", "dns.malformed", "http.malformed"}))


@unittest.skipUnless(shutil.which("tshark"), "tshark não instalado")
class TsharkTests(Loaded):
    def test_layers_and_transport_fields_of_every_packet(self):
        engine = DissectionEngine()
        for name in ("app_traffic", *LOSSY):
            path = CAPTURE.parent / f"{name}.pcap"
            capture = read_capture(str(path))
            rows = tshark("frame", "frame.number", "ip.src", "ipv6.src", "ip.ttl", "ipv6.hlim",
                          "tcp.seq_raw", "tcp.ack_raw", "tcp.len", "tcp.window_size_value",
                          "tcp.flags", "udp.srcport", "udp.length", capture=path)
            self.assertEqual(len(rows), len(capture.packets))
            for packet, row in zip(capture.packets, rows, strict=True):
                item = engine.dissect(packet, capture.linktype)
                # ICMP repete os campos do pacote original; interessa o externo.
                row = [value.split("|")[0] for value in row]
                self.assertEqual(int(row[0]), packet.index + 1)
                ip = item.ip.fields if item.ip else {}
                self.assertEqual(ip.get("src", ""), row[1] or row[2])
                self.assertEqual(str(ip.get("ttl", ip.get("hop_limit", ""))), row[3] or row[4])
                tcp, udp = item.get("tcp"), item.get("udp")
                if tcp:
                    fields = tcp.fields
                    self.assertEqual([str(fields[key]) for key in (
                        "seq", "ack", "payload_length", "window")], row[5:9])
                    bits = sum(1 << ("FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR").index(flag)
                               for flag in fields["flags"])
                    self.assertEqual(bits, number(row[9]))
                if udp:
                    self.assertEqual([str(udp.fields["src_port"]), str(udp.fields["length"])], row[10:])

    def test_dns_messages(self):
        rows = {(number(row[0]), row[1] == "True" or row[1] == "1", row[2], number(row[3] or "0"),
                 number(row[4]))
                for row in tshark("dns && !icmp && !icmpv6", "dns.id", "dns.flags.response",
                                  "dns.qry.name", "dns.flags.rcode", "dns.count.answers")}
        ours = set()
        engine = DissectionEngine()
        for packet in self.capture.packets:
            item = engine.dissect(packet, self.capture.linktype)
            if item.get("dns"):
                ours.add(self.dns_key(item.get("dns").fields))
        for application in self.result.applications.values():
            if application.protocol == "dns":
                ours |= {self.dns_key(message.fields) for message in application.messages}
        self.assertEqual(ours, rows)

    @staticmethod
    def dns_key(fields):
        return (fields["id"], fields["response"], fields["questions"][0]["name"], fields["rcode"],
                len(fields["answers"]))

    def test_http_messages(self):
        requests = [(row[0], row[1]) for row in
                    tshark("http.request", "http.request.method", "http.request.uri")]
        self.assertEqual([(item.request.fields["method"], item.request.fields["target"])
                          for item in self.result.http], requests)
        statuses = [int(row[0]) for row in tshark("http.response", "http.response.code")]
        complete = [item.response.fields["status"] for item in self.result.http if item.response.complete]
        # O tshark pode omitir a resposta cujo corpo nunca se completa.
        self.assertIn(statuses, (complete, [item.response.fields["status"] for item in self.result.http]))

    def test_tls_handshake_fields(self):
        hellos = {(number(row[0]), row[1]) for row in tshark(
            "tls.handshake.type == 1", "tcp.srcport", "tls.handshake.extensions_server_name")}
        self.assertEqual({(self.client_port(item), item.server_name) for item in self.result.tls}, hellos)
        servers = {(number(row[0]), number(row[1])) for row in tshark(
            "tls.handshake.type == 2", "tcp.dstport", "tls.handshake.ciphersuite")}
        ours = {(self.client_port(item), item.server_hello.fields["cipher"])
                for item in self.result.tls if item.server_hello}
        self.assertEqual({port for port, _ in ours}, {port for port, _ in servers})
        self.assertEqual(len({name for _, name in ours}), len({code for _, code in servers}))
        alerts = sorted((number(row[0]) - 1, number(row[1])) for row in tshark(
            "tls.alert_message.desc", "frame.number", "tls.alert_message.desc"))
        self.assertEqual(sorted((alert.packets[0], alert.fields["code"]) for item in self.result.tls
                                for alert in item.alerts if not alert.fields["encrypted"]), alerts)

    @staticmethod
    def client_port(item):
        return max(map(int, re.findall(r":(\d+)(?:->|$)", item.flow)))

    def test_flow_totals(self):
        for name in ("app_traffic", *LOSSY):
            path = CAPTURE.parent / f"{name}.pcap"
            capture = read_capture(str(path))
            for protocol in ("tcp", "udp"):
                totals = {}
                for row in tshark(f"{protocol}.port", f"{protocol}.stream", "frame.len", "icmp.type",
                                  "icmpv6.type", capture=path):
                    if row[2] or row[3]:
                        continue  # pacote citado dentro de um erro ICMP
                    count, size = totals.get(row[0], (0, 0))
                    totals[row[0]] = (count + 1, size + int(row[1]))
                flows = [(flow.packet_count, flow.bytes_total)
                         for flow in analyze_capture(capture.packets, linktype=capture.linktype).flows
                         if flow.protocol == protocol]
                self.assertEqual(sorted(flows), sorted(totals.values()), f"{name}/{protocol}")

    def test_saved_file_is_read_identically(self):
        import tempfile

        from traffic.writer import make_writer
        for kind in ("pcap", "pcapng"):
            with tempfile.TemporaryDirectory() as folder:
                path = Path(folder, f"copia.{kind}")
                with open(path, "wb") as handle:
                    writer = make_writer(handle, kind, metadata=self.capture.metadata, comment="cópia")
                    for packet in self.capture.packets:
                        writer.write(packet)
                    writer.close()
                fields = ("frame.number", "frame.time_epoch", "frame.len", "tcp.seq_raw", "udp.checksum")
                self.assertEqual(tshark("frame", *fields, capture=path), tshark("frame", *fields))


def _isolated_network():
    if not shutil.which("unshare"):
        return False
    return subprocess.run(["unshare", "-Urn", "true"], capture_output=True).returncode == 0


@unittest.skipUnless(_isolated_network(), "namespace de rede sem privilégio indisponível")
class LiveMonitorTests(unittest.TestCase):
    def test_continuous_capture_diagnoses_real_traffic(self):
        done = subprocess.run(["unshare", "-Urn", sys.executable, str(PROBE)], cwd=ROOT,
                              capture_output=True, text=True, timeout=60)
        if done.returncode == 77:
            self.skipTest(done.stderr.strip())
        self.assertEqual(done.returncode, 0, done.stderr)
        result = json.loads(done.stdout)
        self.assertEqual(result["code"], 0)
        events = result["events"]
        self.assertEqual((events[0]["event"], events[-1]["event"]), ("start", "end"))
        self.assertEqual(events[-1]["reason"], "stopped")
        rules = {row["rule"] for row in events if row["event"] == "finding"}
        self.assertLessEqual({"tcp.connection_refused", "http.server_error", "icmp.unreachable"}, rules)
        streams = [row for row in events if row["event"] == "stream" and row["application"] == "http"]
        self.assertEqual(len(streams), result["requests"])
        self.assertTrue(any(row["closed_by"] == "finished" for row in streams))
        statistics = events[-1]["statistics"]
        self.assertEqual(statistics["captured_packets"],
                         statistics["analyzed_packets"] + statistics["loss"]["queue"])
        self.assertEqual(statistics["loss"]["dropped_by_kernel"], 0)
        self.assertEqual(result["saved_packets"], statistics["analyzed_packets"])


if __name__ == "__main__":
    unittest.main()
