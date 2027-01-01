"""Emite os quadros de um PCAP na interface de loopback, na cadência pedida.

Só envia em ``lo`` e exige um namespace de rede sem outras interfaces.
"""

from __future__ import annotations

import json
import os
import socket
import struct
import sys
import time


def frames(path: str) -> list[bytes]:
    out = []
    with open(path, "rb") as handle:
        handle.read(24)
        while header := handle.read(16):
            out.append(handle.read(struct.unpack("<IIII", header)[2]))
    return out


def main(path: str, rate: float, pattern: str) -> None:
    if set(os.listdir("/sys/class/net")) - {"lo"} and \
            [name for _, name in socket.if_nameindex()] != ["lo"]:
        raise SystemExit("recusado: há outras interfaces; execute em namespace isolado")
    data = frames(path)
    kind, _, value = pattern.partition(":")
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    sock.bind(("lo", 0))
    start = time.monotonic()
    offset = 0.0  # pausas acumuladas
    burst = int(value) if kind in ("burst", "burst_then_steady") else 0
    for index, frame in enumerate(data):
        if kind == "idle" and index == len(data) // 2:
            offset += float(value)
        if rate > 0:
            if kind == "burst":
                due = (index // burst) * burst / rate
            elif kind == "burst_then_steady":
                due = max(index - burst, 0) / rate
            else:
                due = index / rate
            wait = start + offset + due - time.monotonic()
            if wait > 0:
                time.sleep(wait)
        sock.send(frame)
    print(json.dumps({"sent": len(data), "seconds": time.monotonic() - start}))


if __name__ == "__main__":
    main(sys.argv[1], float(sys.argv[2]), sys.argv[3])
