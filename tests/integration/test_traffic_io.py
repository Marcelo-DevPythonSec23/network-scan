"""Leitura e escrita de capturas, configuração, CSV e pipeline contínuo."""

import contextlib
import io
import json
import os
import struct
import tempfile
import threading
import unittest
from pathlib import Path

from CLI.commands.traffic import run_traffic
from CLI.parser import parse_args
from reporting.csv_safe import csv_cell, csv_text
from tests.tools.packets import CLIENT, SERVER, Conversation, dns, packet, udp
from traffic.config import ConfigError, TrafficConfig, load_config, parse_config
from traffic.pcap import (
    CaptureInterface, CaptureMetadata, CaptureReader, PcapPacket, PcapReadError,
    parse_pcapng_bytes, read_capture,
)
from traffic.pipeline import CapturePipeline, FileSource, LatencyHistogram, Limits, RotatingOutput
from traffic.writer import CaptureWriteError, PcapngWriter, PcapWriter, format_for

ROOT = Path(__file__).resolve().parents[2]
APP = ROOT / "tests" / "fixtures" / "app_traffic.pcap"


def cli(*arguments):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = run_traffic(parse_args(["traffic", *map(str, arguments)]))
    return code, out.getvalue(), err.getvalue()


class WriterTests(unittest.TestCase):
    def metadata(self):
        return CaptureMetadata(
            interfaces=[CaptureInterface(1, 96, name="eth0", filter="tcp",
                                         statistics={"received": 10, "dropped_by_os": 2}),
                        CaptureInterface(101, name="tun0")],
            names={"10.0.0.1": ["um.test"], "2001:db8::1": ["seis.test"]},
            secrets=[(0x544C534B, b"CLIENT_RANDOM x y\n")])

    def packets(self):
        return [PcapPacket(0, 5, 123456, 60, 90, b"a" * 60, 0, 1, 5_123_456_789, ("nota",)),
                PcapPacket(1, 6, 0, 21, 21, b"E" * 21, 1, 101, 6_000_000_001)]

    def round_trip(self, **options):
        buffer = io.BytesIO()
        writer = PcapngWriter(buffer, self.metadata(), **options)
        for item in self.packets():
            writer.write(item)
        writer.close()
        return parse_pcapng_bytes(buffer.getvalue())

    def test_pcapng_preserves_packets_interfaces_and_comments(self):
        result = self.round_trip(comment="caso 7")
        self.assertEqual(result.warnings, ())
        for got, sent in zip(result.packets, self.packets(), strict=True):
            for name in ("data", "original_len", "linktype", "timestamp_ns", "interface_id", "comments"):
                self.assertEqual(getattr(got, name), getattr(sent, name), name)
        metadata = result.metadata
        self.assertEqual([item.name for item in metadata.interfaces], ["eth0", "tun0"])
        self.assertEqual(metadata.interfaces[0].statistics, {"received": 10, "dropped_by_os": 2})
        self.assertEqual(metadata.names, self.metadata().names)

    def test_secrets_are_written_only_on_request_and_never_printed(self):
        self.assertEqual(self.round_trip().metadata.secrets, [])
        kept = self.round_trip(include_secrets=True).metadata
        self.assertEqual(kept.secrets, self.metadata().secrets)
        self.assertNotIn("CLIENT_RANDOM", json.dumps(kept.to_dict()))

    def test_pcap_keeps_nanoseconds_and_refuses_mixed_links(self):
        buffer = io.BytesIO()
        writer = PcapWriter(buffer)
        writer.write(self.packets()[0])
        with self.assertRaises(CaptureWriteError):
            writer.write(self.packets()[1])
        buffer.seek(0)
        got = list(CaptureReader(buffer))
        self.assertEqual((got[0].timestamp_ns, got[0].original_len), (5_123_456_789, 90))

    def test_format_by_extension(self):
        self.assertEqual([format_for("a.pcap"), format_for("a.pcapng"), format_for("a"),
                          format_for("a.pcap", "pcapng")], ["pcap", "pcapng", "pcapng", "pcapng"])

    def test_truncation_at_every_byte_never_breaks_the_reader(self):
        buffer = io.BytesIO()
        writer = PcapngWriter(buffer, self.metadata(), include_secrets=True)
        for item in self.packets():
            writer.write(item)
        writer.close()
        whole = buffer.getvalue()
        for size in range(len(whole)):
            try:
                result = parse_pcapng_bytes(whole[:size])
            except PcapReadError:
                continue
            self.assertLessEqual(len(result.packets), 2)
            for got, sent in zip(result.packets, self.packets()):
                self.assertEqual(got.data, sent.data)

    def test_oversized_block_is_refused_without_allocating(self):
        head = struct.pack("<IIIHHqI", 0x0A0D0D0A, 28, 0x1A2B3C4D, 1, 0, -1, 28)
        with contextlib.suppress(PcapReadError):
            self.assertEqual(parse_pcapng_bytes(head + struct.pack("<II", 6, 0xFFFFFFFC)).packets, ())


class ConfigTests(unittest.TestCase):
    def test_defaults_round_trip(self):
        values = TrafficConfig().to_dict()
        del values["source"]
        self.assertEqual(parse_config(json.loads(json.dumps(values))), TrafficConfig())

    def test_errors_name_the_key(self):
        for values, text in (
                ([], "configuração"), ({"x": 1}, "x"), ({"timing": {"idle": 1}}, "timing.idle"),
                ({"timing": {"idle_seconds": "1"}}, "timing.idle_seconds"),
                ({"timing": {"idle_seconds": -1}}, "timing.idle_seconds"),
                ({"timing": {"burst_min_packets": 1.5}}, "burst_min_packets"),
                ({"reassembly": {"overlap_policy": "x"}}, "overlap_policy"),
                ({"reassembly": {"verify_checksums": 1}}, "verify_checksums"),
                ({"diagnostics": {"disabled": ["nada"]}}, "nada"),
                ({"diagnostics": {"severity": {"tcp.reset": "x"}}}, "tcp.reset"),
                ({"dissectors": {"decode_as": {"udp": {}}}}, "decode_as"),
                ({"dissectors": {"decode_as": {"udp.port": {"x": "dns"}}}}, "udp.port"),
                ({"services": {"names": {"8443": "x"}}}, "services.names"),
                ({"pipeline": {"queue_packets": 0}}, "queue_packets")):
            with self.assertRaises(ConfigError) as caught:
                parse_config(values)
            self.assertIn(text, str(caught.exception))

    def test_plugin_path_is_relative_to_the_file(self):
        with tempfile.TemporaryDirectory() as folder:
            source = (ROOT / "examples/dissectors/ntp.py").read_text()
            Path(folder, "ntp.py").write_text(source)
            os.chmod(Path(folder, "ntp.py"), 0o600)
            path = Path(folder, "c.json")
            path.write_text('{"dissectors": {"plugins": ["ntp.py"], "disabled": ["dns"]}}')
            registry = load_config(str(path)).registry()
            self.assertIsNotNone(registry.get("ntp"))
            self.assertIsNone(registry.get("dns"))
            path.write_text("{")
            with self.assertRaises(ConfigError):
                load_config(str(path))


class CsvTests(unittest.TestCase):
    def test_formulas_are_neutralized_and_numbers_kept(self):
        for text in ("=1+1", "+1", "-1", "@x", "\tx", "  =x"):
            self.assertTrue(str(csv_cell(text)).startswith("'"), repr(text))
        self.assertEqual([csv_cell(value) for value in (-1, 2.5, None, True, "ok")],
                         [-1, 2.5, "", "true", "ok"])
        self.assertEqual(csv_text(("a",), [('x,"y"\n',)]), 'a\n"x,""y""\n"')

    def test_hostile_name_from_the_network_is_neutralized(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "x.pcap")
            with open(path, "wb") as handle:
                writer = PcapWriter(handle)
                writer.write(packet(0, 1, Conversation().open().client(
                    b"GET / HTTP/1.1\r\nHost: =cmd()\r\n\r\n").packets[3].data))
            code, out, _ = cli("app", path, "--format", "csv")
            self.assertEqual(code, 0)
            self.assertIn(",'=cmd(),", out)


class CommandTests(unittest.TestCase):
    def test_every_command_in_every_format(self):
        for command in ("read", "stats", "flows", "debug", "app", "timing", "timeline", "export", "follow"):
            for kind in ("text", "json", "csv"):
                with self.subTest(command=command, format=kind):
                    code, out, err = cli(command, APP, "--format", kind)
                    self.assertEqual((code, err), (0, ""))
                    self.assertTrue(out.strip())
                    if kind == "json":
                        json.loads(out)
        for command in ("rules", "dissectors"):
            self.assertEqual(cli(command, "--format", "csv")[0], 0)

    def test_effective_configuration_can_be_reused(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "c.json")
            Path(path).write_text(cli("config")[1])
            self.assertEqual(cli("debug", APP, "--config", path)[0], 0)
            Path(path).write_text('{"nada": 1}')
            code, out, err = cli("debug", APP, "--config", path)
            self.assertEqual((code, out), (2, ""))
            self.assertIn("nada", err)

    def test_save_filters_and_refuses_to_overwrite(self):
        with tempfile.TemporaryDirectory() as folder:
            target = os.path.join(folder, "dns.pcapng")
            self.assertEqual(cli("save", APP, "--protocol", "dns", "--output", target)[0], 0)
            saved = read_capture(target)
            original = {item.data: item for item in read_capture(str(APP)).packets}
            self.assertGreater(len(saved.packets), 10)
            for item in saved.packets:
                self.assertEqual(item.timestamp_sec, original[item.data].timestamp_sec)
            self.assertEqual(os.stat(target).st_mode & 0o777, 0o600)
            before = Path(target).read_bytes()
            self.assertEqual(cli("save", APP, "--output", target)[0], 2)
            self.assertEqual(cli("save", target, "--output", target, "--overwrite")[0], 2)
            self.assertEqual(Path(target).read_bytes(), before)
            self.assertEqual(cli("save", APP, "--output", target, "--overwrite")[0], 0)

    def test_failed_save_leaves_no_partial_file(self):
        with tempfile.TemporaryDirectory() as folder:
            source, target = os.path.join(folder, "a.pcapng"), os.path.join(folder, "b.pcap")
            with open(source, "wb") as handle:
                writer = PcapngWriter(handle)
                writer.write(PcapPacket(0, 1, 0, 1, 1, b"a", 0, 1))
                writer.write(PcapPacket(1, 1, 0, 1, 1, b"a", 1, 101))
                writer.close()
            code, _, err = cli("save", source, "--output", target)
            self.assertEqual((code, os.path.exists(target)), (2, False))
            self.assertIn("pcapng", err)

    def test_selection_keeps_the_whole_connection(self):
        code, out, _ = cli("app", APP, "--kind", "http", "--contains", "/erro", "--format", "json")
        self.assertEqual(code, 0)
        self.assertEqual(len(json.loads(out)["http"]), 7)
        code, out, _ = cli("read", APP, "--protocol", "icmpv6", "--format", "json")
        self.assertEqual([row["protocols"][-1] for row in json.loads(out)], ["icmpv6"])

    def test_bad_input_is_an_error_not_a_traceback(self):
        for arguments in (("debug", APP, "--rule", "nada"), ("dissectors", "nada"),
                          ("stats", "/nao/existe"), ("save", "/nao/existe", "--output", "/tmp/x"),
                          ("monitor", "--read", "/nao/existe")):
            code, _, err = cli(*arguments)
            self.assertEqual(code, 2, arguments)
            self.assertIn("error:", err)


class ListSource:
    live = True
    linktype = 1

    def __init__(self, packets, *, fail=False, idle=False):
        self._packets, self._fail, self._idle = packets, fail, idle

    def packets(self):
        yield from self._packets
        if self._fail:
            raise OSError("interface removida")
        while self._idle:
            yield None

    def counters(self):
        return {"dropped_by_kernel": 3}

    def metadata(self):
        return CaptureMetadata()


class PipelineTests(unittest.TestCase):
    def run_pipeline(self, source, *, limits=None, output=None, **settings):
        events = []
        config = parse_config({"pipeline": {"statistics_interval": 0, **settings}})
        pipeline = CapturePipeline(source, events.append, config=config, limits=limits,
                                   output=output, streams=True)
        return pipeline.run(), events

    def test_file_through_pipeline_matches_offline_analysis(self):
        with open(APP, "rb") as handle:
            report, events = self.run_pipeline(FileSource(CaptureReader(handle)))
        code, out, _ = cli("debug", APP, "--format", "json")
        self.assertEqual(code, 0)
        offline = {row["id"] for row in json.loads(out)["findings"]}
        self.assertEqual({row["id"] for row in events if row["event"] == "finding"}, offline)
        self.assertEqual((report.reason, events[0]["event"], events[-1]["event"]),
                         ("source_end", "start", "end"))
        statistics = report.statistics
        self.assertEqual(statistics["captured_packets"], statistics["analyzed_packets"])
        self.assertEqual(statistics["loss"]["queue"], 0)
        json.dumps(events)

    def test_full_queue_drops_are_counted_separately(self):
        frames = [packet(index, 1 + index / 1e4, udp(b"x", 1, 2)) for index in range(5000)]
        report, _ = self.run_pipeline(ListSource(frames), queue_packets=1, backpressure="drop")
        statistics = report.statistics
        self.assertGreater(statistics["loss"]["queue"], 0)
        self.assertEqual(statistics["loss"]["dropped_by_kernel"], 3)
        self.assertEqual(statistics["captured_packets"],
                         statistics["analyzed_packets"] + statistics["loss"]["queue"])
        report, _ = self.run_pipeline(ListSource(frames), queue_packets=1, backpressure="block")
        self.assertEqual((report.statistics["loss"]["queue"], report.statistics["analyzed_packets"]),
                         (0, 5000))

    def test_limits(self):
        frames = [packet(index, index + 1, udp(b"x", 1, 2)) for index in range(100)]
        size = len(frames[0].data)
        for limits, reason, count in ((Limits(packets=7), "packets", 7),
                                      (Limits(bytes=size * 3), "bytes", 3)):
            report, _ = self.run_pipeline(ListSource(frames), limits=limits)
            self.assertEqual((report.reason, report.statistics["captured_packets"]), (reason, count))
        report, _ = self.run_pipeline(ListSource(frames, idle=True), limits=Limits(seconds=0.2))
        self.assertEqual((report.reason, report.statistics["analyzed_packets"]), ("duration", 100))

    def test_source_failure_keeps_what_was_captured(self):
        frames = [packet(0, 1, udp(dns(1))),
                  packet(1, 1.1, udp(dns(1, response=True, code=3), 53, 40000, SERVER, CLIENT))]
        report, events = self.run_pipeline(ListSource(frames, fail=True))
        self.assertEqual(report.reason, "error")
        self.assertIn("interface removida", report.error)
        self.assertIn("dns.nxdomain", [row.get("rule") for row in events])

    def test_stop_from_another_thread(self):
        pipeline = CapturePipeline(ListSource([packet(0, 1, udp(b"x", 1, 2))], idle=True),
                                   lambda _event: None)
        timer = threading.Timer(0.3, pipeline.stop)
        timer.start()
        self.assertEqual(pipeline.run().reason, "stopped")
        self.assertNotIn("traffic-capture", [thread.name for thread in threading.enumerate()])

    def test_consumer_failure_stops_the_capture_thread(self):
        def explode(_event):
            raise BrokenPipeError
        with self.assertRaises(BrokenPipeError):
            CapturePipeline(ListSource([], idle=True), explode).run()
        events = []

        def later(event):
            events.append(event)
            if event["event"] == "statistics":
                raise BrokenPipeError
        config = parse_config({"pipeline": {"statistics_interval": 0.1}})
        with self.assertRaises(BrokenPipeError):
            CapturePipeline(ListSource([], idle=True), later, config=config).run()
        self.assertNotIn("traffic-capture", [thread.name for thread in threading.enumerate()])

    def test_rotation_keeps_only_its_newest_files(self):
        frames = [packet(index, index + 1, udp(b"x" * 500, 1, 2)) for index in range(40)]
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, "c.99999.pcap").write_text("de outra execução")
            source = ListSource(frames)
            output = RotatingOutput(os.path.join(folder, "c.pcap"), "pcap", source,
                                    rotate_bytes=3000, keep=3)
            self.run_pipeline(source, output=output, backpressure="block")
            self.assertEqual(len(output.files), 3)
            self.assertGreater(output.removed, 0)
            self.assertEqual(len(os.listdir(folder)), 4)
            last = read_capture(output.files[-1]).packets
            self.assertEqual(last[-1].data, frames[-1].data)

    def test_histogram_bounds(self):
        histogram = LatencyHistogram()
        for value in range(1, 101):
            histogram.add(value / 1000)
        self.assertGreaterEqual(histogram.percentile(50), 0.05)
        self.assertLessEqual(histogram.percentile(99), histogram.maximum)


if __name__ == "__main__":
    unittest.main()
