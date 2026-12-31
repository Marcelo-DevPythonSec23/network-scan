"""Exercita ``traffic monitor`` ao vivo; deve rodar em ``unshare -Urn``.

Gera HTTP com erro, porta TCP recusada e porta UDP fechada, encerra o monitor por
SIGINT e imprime um JSON com os eventos.
"""

import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.getcwd())

from traffic.libpcap_backend import is_available  # noqa: E402
from traffic.pcap import read_capture  # noqa: E402

REQUESTS = 30


def main() -> int:
    if not is_available():
        print("libpcap indisponível", file=sys.stderr)
        return 77
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    server = socket.create_server(("127.0.0.1", 80))

    def serve() -> None:
        while True:
            connection, _ = server.accept()
            with connection:
                connection.recv(4096)
                connection.sendall(b"HTTP/1.1 503 Fora\r\nContent-Length: 3\r\nConnection: close\r\n\r\nnao")

    threading.Thread(target=serve, daemon=True).start()
    with tempfile.TemporaryDirectory() as folder:
        saved, config = os.path.join(folder, "x.pcapng"), os.path.join(folder, "c.json")
        with open(config, "w", encoding="utf-8") as handle:
            json.dump({"pipeline": {"stream_linger_seconds": 0.5, "statistics_interval": 1}}, handle)
        monitor = subprocess.Popen(
            [sys.executable, "main.py", "traffic", "monitor", "--interface", "lo", "--streams",
             "--output", saved, "--config", config], stdout=subprocess.PIPE, text=True)
        assert monitor.stdout is not None
        lines = [monitor.stdout.readline()]  # "start": a captura já está ativa
        for _ in range(REQUESTS):
            with socket.create_connection(("127.0.0.1", 80)) as client:
                client.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
                while client.recv(4096):
                    pass
        with socket.socket() as closed:
            closed.connect_ex(("127.0.0.1", 81))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as closed:
            closed.sendto(b"x", ("127.0.0.1", 82))
        time.sleep(3)
        monitor.send_signal(signal.SIGINT)
        output, _ = monitor.communicate(timeout=20)
        lines += output.splitlines()
        print(json.dumps({"code": monitor.returncode, "requests": REQUESTS,
                          "events": [json.loads(line) for line in lines],
                          "saved_packets": len(read_capture(saved).packets)}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
