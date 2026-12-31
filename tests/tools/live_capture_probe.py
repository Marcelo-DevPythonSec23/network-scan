"""Captura ao vivo real em um namespace de rede isolado (via unshare -Urn).

Envia datagramas que casam e que não casam com o filtro, a uma taxa conhecida,
e imprime em JSON o que a libpcap entregou.
"""

import argparse
import json
import resource
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from traffic.libpcap_backend import capture_live  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--interface", default="lo")
    parser.add_argument("--filter", default="udp dst port 9999")
    parser.add_argument("--matching", type=int, default=50)
    parser.add_argument("--other", type=int, default=30)
    parser.add_argument("--payload", type=int, default=100)
    parser.add_argument("--rate", type=float, default=0, help="pacotes/s (0 = máximo)")
    parser.add_argument("--snaplen", type=int, default=262144)
    parser.add_argument("--buffer-size", type=int, default=None)
    parser.add_argument("--timeout", type=float, default=3.0)
    args = parser.parse_args()
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    sent_in = [0.0]

    def send() -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            start = time.perf_counter()
            for port, count in ((9998, args.other), (9999, args.matching)):
                for number in range(count):
                    sock.sendto(number.to_bytes(4, "big") + b"x" * (args.payload - 4),
                                ("127.0.0.1", port))
                    if args.rate:
                        while time.perf_counter() - start < number / args.rate:
                            pass
            sent_in[0] = time.perf_counter() - start

    sender = threading.Thread(target=send)
    cpu = time.process_time()
    result = capture_live(
        interface=args.interface, bpf_filter=args.filter, timeout=args.timeout,
        max_packets=args.matching, snaplen=args.snaplen, buffer_size=args.buffer_size,
        on_ready=sender.start,
    )
    sender.join()
    offsets = {1: 42, 113: 44, 276: 48}[result.linktype]
    print(json.dumps({
        **result.statistics(),
        "linktype": result.linktype,
        "warnings": result.warnings,
        "sent_matching": args.matching,
        "send_seconds": sent_in[0],
        "cpu_seconds": time.process_time() - cpu,
        "max_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
        "sequence": [int.from_bytes(packet["data"][offsets:offsets + 4], "big")
                     for packet in result.packets],
        "captured_lengths": sorted({packet["captured_len"] for packet in result.packets}),
        "original_lengths": sorted({packet["original_len"] for packet in result.packets}),
    }))


if __name__ == "__main__":
    main()
