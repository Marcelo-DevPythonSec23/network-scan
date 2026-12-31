"""Validação do módulo traffic contra referências externas.

* Verdade de campo: SHA-256 dos dados enviados pelas aplicações nas capturas de
  ``tests/fixtures`` (geradas por ``tests/tools/generate_tcp_captures.py``).
* ``tshark``: bytes do Follow Stream e eventos ``tcp.analysis.*``.
* ``tcpdump``: bytecode BPF.
* Kernel: captura ao vivo em namespace de rede isolado.

Cada grupo é ignorado, com motivo, quando a ferramenta não existe.
"""

import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from traffic.bpf import BpfFilter, filter_packets
from traffic.libpcap_backend import is_available as libpcap_available
from traffic.pcap import read_capture
from traffic.reassembly import CLIENT_TO_SERVER, SERVER_TO_CLIENT, reassemble_tcp

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "tests" / "fixtures"
PROBE = ROOT / "tests" / "tools" / "live_capture_probe.py"
CAPTURES = ("tcp_loss_only", "tcp_lossy_ipv4", "tcp_lossy_ipv6")

EXPRESSIONS = (
    "", "tcp port 80", "host 127.0.0.1", "ip6 and tcp", "tcp portrange 8000-9000",
    "tcp[tcpflags] & (tcp-syn|tcp-fin) != 0", "greater 1000 and src port 8080",
    "not (tcp dst port 8080)", "ip[8] > 32 or ip6[7] > 32",
)


def run(*command, timeout=60):
    return subprocess.run(command, capture_output=True, text=True, timeout=timeout, check=True).stdout


def load(name):
    path = FIXTURES / f"{name}.pcap"
    capture = read_capture(str(path))
    return path, capture, reassemble_tcp(capture.packets, linktype=capture.linktype)


class GroundTruthTests(unittest.TestCase):
    def test_reassembled_bytes_match_what_applications_sent(self):
        for name in CAPTURES:
            path, _, result = load(name)
            expected = json.loads((path.parent / (path.name + ".json")).read_text())["connections"]
            self.assertEqual(len(result.streams), len(expected))
            for stream in result.streams:
                truth = expected[str(stream.client[1])]
                for side in (CLIENT_TO_SERVER, SERVER_TO_CLIENT):
                    data = stream.directions[side].data
                    self.assertEqual(len(data), truth["bytes"], name)
                    self.assertEqual(hashlib.sha256(data).hexdigest(), truth[f"{side}_sha256"])
                self.assertTrue(stream.complete)
                self.assertEqual(stream.state, "closed")

    def test_fixtures_exercise_loss_and_reordering(self):
        found = set()
        for name in CAPTURES:
            for stream in load(name)[2].streams:
                found |= set(stream.event_counts())
        self.assertLessEqual({"retransmission", "out_of_order", "duplicate_ack",
                              "previous_segment_not_captured"}, found)


@unittest.skipUnless(shutil.which("tshark"), "tshark não instalado")
class TsharkDifferentialTests(unittest.TestCase):
    FILTERS = {
        "fast_retransmission": "tcp.analysis.fast_retransmission",
        "spurious_retransmission": "tcp.analysis.spurious_retransmission",
        "out_of_order": "tcp.analysis.out_of_order",
        "duplicate_ack": "tcp.analysis.duplicate_ack",
        "zero_window": "tcp.analysis.zero_window",
        "window_update": "tcp.analysis.window_update",
        "window_full": "tcp.analysis.window_full",
        "keep_alive": "tcp.analysis.keep_alive",
        "previous_segment_not_captured": "tcp.analysis.lost_segment",
        "acked_unseen_segment": "tcp.analysis.ack_lost_segment",
    }

    def frames(self, path, display_filter):
        output = run("tshark", "-r", str(path), "-Y", display_filter,
                     "-T", "fields", "-e", "frame.number")
        return {int(line) - 1 for line in output.split()}

    def test_follow_stream_bytes(self):
        for name in CAPTURES:
            path, _, result = load(name)
            for stream in result.streams:
                output = run("tshark", "-r", str(path), "-q", "-z",
                             f"follow,tcp,raw,{stream.stream_id}")
                sides = {CLIENT_TO_SERVER: "", SERVER_TO_CLIENT: ""}
                for line in output.splitlines():
                    if line.strip() and all(c in "0123456789abcdef" for c in line.strip()):
                        side = SERVER_TO_CLIENT if line.startswith("\t") else CLIENT_TO_SERVER
                        sides[side] += line.strip()
                for side, text in sides.items():
                    self.assertEqual(stream.directions[side].data, bytes.fromhex(text),
                                     (name, stream.stream_id, side))

    def events(self, result):
        found = {}
        for stream in result.streams:
            for event in stream.events:
                found.setdefault(event["kind"], set()).add(event["packet_index"])
        return found

    def test_events_are_identical_without_ack_reordering(self):
        path, _, result = load("tcp_loss_only")
        events = self.events(result)
        for kind, display_filter in self.FILTERS.items():
            self.assertEqual(events.get(kind, set()), self.frames(path, display_filter), kind)

    def test_same_resent_segments_are_found_under_reordering(self):
        # Com ACKs fora de ordem o rótulo pode diferir: o tshark compara com o
        # último ACK visto; aqui usa-se o maior ACK cumulativo.
        ours = ("retransmission", "fast_retransmission", "spurious_retransmission", "out_of_order")
        for name in CAPTURES:
            path, _, result = load(name)
            events = self.events(result)
            self.assertEqual(
                set().union(*(events.get(kind, set()) for kind in ours)),
                self.frames(path, "tcp.analysis.retransmission or tcp.analysis.out_of_order"),
                name)


@unittest.skipUnless(shutil.which("tcpdump") and libpcap_available(),
                     "tcpdump ou libpcap ausente")
class TcpdumpDifferentialTests(unittest.TestCase):
    def test_bytecode(self):
        for optimize in (True, False):
            for expression in EXPRESSIONS:
                flags = [] if optimize else ["-O"]
                reference = run("tcpdump", "-y", "EN10MB", "-s", "262144", *flags,
                                "-ddd", expression).split("\n")
                with BpfFilter(expression, optimize=optimize) as program:
                    ours = [f"{i.code} {i.jt} {i.jf} {i.k}" for i in program.instructions]
                self.assertEqual([str(len(ours)), *ours], reference[: len(ours) + 1], expression)

    def test_selected_packets(self):
        for name in CAPTURES:
            path = FIXTURES / f"{name}.pcap"
            capture = read_capture(str(path))
            for expression in EXPRESSIONS:
                with tempfile.TemporaryDirectory() as folder:
                    output = f"{folder}/out.pcap"
                    run("tcpdump", "-r", str(path), "-w", output, expression)
                    reference = [(p.timestamp_ns, p.data) for p in read_capture(output).packets]
                ours = filter_packets(capture.packets, expression, linktype=capture.linktype)
                self.assertEqual([(p.timestamp_ns, p.data) for p in ours], reference, expression)


def _isolated_network() -> bool:
    if not (shutil.which("unshare") and shutil.which("ip") and libpcap_available()):
        return False
    probe = subprocess.run(["unshare", "-Urn", "ip", "link", "set", "lo", "up"],
                           capture_output=True, check=False)
    return probe.returncode == 0


@unittest.skipUnless(_isolated_network(), "namespace de rede sem privilégio indisponível")
class LiveCaptureTests(unittest.TestCase):
    def probe(self, *arguments):
        return json.loads(run("unshare", "-Urn", sys.executable, str(PROBE), *arguments, timeout=30))

    def test_kernel_filter_delivers_only_matching_packets_in_order(self):
        for interface in ("lo", "any"):
            report = self.probe("--interface", interface)
            self.assertEqual(report["sequence"], list(range(50)), interface)
            self.assertEqual(report["dropped_by_kernel"], 0)

    def test_snaplen_preserves_original_length(self):
        report = self.probe("--snaplen", "60")
        self.assertEqual((report["captured_lengths"], report["original_lengths"]), ([60], [142]))

    def test_timeout_is_honoured_without_matching_traffic(self):
        # Regressão: a leitura bloqueante da libpcap nunca expirava sem pacotes.
        report = self.probe("--filter", "tcp", "--timeout", "1")
        self.assertEqual(report["captured"], 0)
        self.assertLess(report["duration_seconds"], 2)


if __name__ == "__main__":
    unittest.main()
