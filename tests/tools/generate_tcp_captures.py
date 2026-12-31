"""Gera capturas TCP reais, com perda e reordenação, para os testes.

Usa as pilhas TCP do kernel em um namespace de rede isolado (nenhum pacote sai
da máquina), ``tc netem`` para degradar o enlace e ``tcpdump`` para capturar.
O SHA-256 dos dados enviados pela aplicação é gravado como verdade de campo,
independente de qualquer dissector.

    unshare -Urn python3 tests/tools/generate_tcp_captures.py SAIDA.pcap \\
        --netem "delay 3ms loss 3% reorder 15% 50%" --connections 4 --max-bytes 40000
"""

import argparse
import hashlib
import json
import random
import socket
import subprocess
import threading
import time


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("output")
    parser.add_argument("--netem", default="delay 3ms loss 3%")
    parser.add_argument("--connections", type=int, default=4)
    parser.add_argument("--max-bytes", type=int, default=40000)
    parser.add_argument("--ipv6", action="store_true")
    parser.add_argument("--slow-reader", action="store_true", help="força janela zero")
    args = parser.parse_args()

    for command in ("ip link set lo mtu 1500 up",
                    f"tc qdisc add dev lo root netem {args.netem}"):
        subprocess.run(command.split(), check=True)
    # Sem segmentação por offload, para que o fio mostre segmentos de tamanho real.
    subprocess.run("ethtool -K lo tso off gso off gro off".split(), check=False,
                   stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
    capture = subprocess.Popen(
        ["tcpdump", "-Z", "root", "-i", "lo", "-U", "-B", "16384", "-w", args.output, "tcp"],
        stderr=subprocess.DEVNULL,
    )
    time.sleep(1)

    family, address = (socket.AF_INET6, "::1") if args.ipv6 else (socket.AF_INET, "127.0.0.1")
    server = socket.socket(family)
    if args.slow_reader:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    server.bind((address, 8080))
    server.listen(64)

    def serve(connection: socket.socket) -> None:
        received = b""
        if args.slow_reader:
            time.sleep(1.5)
        while block := connection.recv(65536):
            received += block
        connection.sendall(received[::-1])
        connection.close()

    def accept() -> None:
        while True:
            connection, _ = server.accept()
            threading.Thread(target=serve, args=(connection,), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()
    expected = {}

    def client(seed: int) -> None:
        generator = random.Random(seed)
        data = generator.randbytes(generator.randint(args.max_bytes // 4, args.max_bytes))
        with socket.create_connection((address, 8080)) as connection:
            port = connection.getsockname()[1]
            connection.sendall(data)
            connection.shutdown(socket.SHUT_WR)
            answer = b""
            while block := connection.recv(65536):
                answer += block
        assert answer == data[::-1]
        expected[port] = {
            "bytes": len(data),
            "client_to_server_sha256": hashlib.sha256(data).hexdigest(),
            "server_to_client_sha256": hashlib.sha256(answer).hexdigest(),
        }

    clients = [threading.Thread(target=client, args=(seed,)) for seed in range(args.connections)]
    for thread in clients:
        thread.start()
    for thread in clients:
        thread.join()
    time.sleep(1.5)  # deixa FIN/ACK finais atravessarem o netem
    capture.terminate()
    capture.wait()
    with open(args.output + ".json", "w", encoding="utf-8") as handle:
        json.dump({"netem": args.netem, "server_port": 8080, "connections": expected},
                  handle, indent=2, sort_keys=True)
        handle.write("\n")


if __name__ == "__main__":
    main()
