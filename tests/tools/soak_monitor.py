"""Teste prolongado do pipeline: a memória deve estabilizar.

Alimenta ``CapturePipeline`` com conexões HTTP, consultas DNS e perdas sintéticas,
sempre com endereços novos, e registra o RSS ao longo do tempo.

    python3 tests/tools/soak_monitor.py --seconds 300
"""

import argparse
import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tests.tools.packets import SERVER, Conversation, dns, packet, udp  # noqa: E402
from traffic.config import parse_config  # noqa: E402
from traffic.pcap import CaptureMetadata  # noqa: E402
from traffic.pipeline import CapturePipeline, Limits  # noqa: E402

PAGE = os.sysconf("SC_PAGE_SIZE")


class Synthetic:
    live, linktype = False, 1

    def packets(self):
        number = 0
        while True:
            now = 1_700_000_000 + number / 50
            host = f"10.{number >> 16 & 255}.{number >> 8 & 255}.{number & 255}"
            talk = Conversation(1024 + number % 60000, src=host, start=now, step=0.001).open()
            talk.client(b"GET /%d HTTP/1.1\r\nHost: x\r\n\r\n" % number, lost=number % 50 == 0)
            talk.server(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n" + b"z" * 1000)
            yield from (talk.close() if number % 10 else talk).packets
            yield packet(0, now, udp(dns(number & 0xFFFF, f"n{number}.test"), src=host))
            if number % 7:
                yield packet(0, now + 0.01, udp(dns(number & 0xFFFF, f"n{number}.test", response=True),
                                                53, 40000, SERVER, host))
            number += 1

    def counters(self):
        return {}

    def metadata(self):
        return CaptureMetadata()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--seconds", type=float, default=300)
    args = parser.parse_args()
    samples = []

    def emit(event: dict) -> None:
        if event["event"] == "statistics":
            pages = int(Path("/proc/self/statm").read_text().split()[1])
            samples.append((round(event["elapsed_seconds"]), event["analyzed_packets"],
                            round(pages * PAGE / 2**20, 1)))

    config = parse_config({"pipeline": {"statistics_interval": max(args.seconds / 30, 1),
                                        "max_flows": 5000}})
    begin = time.monotonic()
    report = CapturePipeline(Synthetic(), emit, config=config, limits=Limits(seconds=args.seconds)).run()
    half = samples[len(samples) // 3][2]
    print(json.dumps({"seconds": round(time.monotonic() - begin), "samples_s_packets_rss_mib": samples,
                      "rss_growth_after_first_third_mib": round(samples[-1][2] - half, 1),
                      "queue_loss": report.statistics["loss"]["queue"],
                      "counters": report.statistics["counters"]}, indent=1))


if __name__ == "__main__":
    main()
