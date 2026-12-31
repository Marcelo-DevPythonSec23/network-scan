"""Gera uma captura real de DNS, HTTP e TLS para os testes.

Servidores e clientes rodam em um namespace de rede isolado: nenhum pacote sai
da máquina. TLS usa OpenSSL (módulo ``ssl``) e certificados criados na hora; as
chaves privadas ficam em um diretório temporário e são apagadas.

    unshare -Urn python3 tests/tools/generate_app_captures.py SAIDA.pcapng
"""

import argparse
import hashlib
import http.client
import json
import os
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TRUTH: dict = {"dns": [], "http": [], "tls": []}


# -- DNS ----------------------------------------------------------------------


def name(text: str) -> bytes:
    return b"".join(bytes([len(part)]) + part.encode() for part in text.split(".")) + b"\0"


def record(kind: int, data: bytes, ttl: int = 300) -> bytes:
    return b"\xc0\x0c" + struct.pack(">HHIH", kind, 1, ttl, len(data)) + data


ANSWERS = {
    ("www.exemplo.test", 1): (0, [record(5, name("cdn.exemplo.test")),
                                  record(1, b"\x0a\x01\x02\x03")]),
    ("www.exemplo.test", 28): (0, [record(28, socket.inet_pton(socket.AF_INET6, "2001:db8::7"))]),
    ("exemplo.test", 15): (0, [record(15, struct.pack(">H", 10) + name("mx.exemplo.test"))]),
    ("exemplo.test", 16): (0, [record(16, b"\x0bv=spf1 -all\x03abc")]),
    ("nada.exemplo.test", 1): (3, []),
    ("quebrado.exemplo.test", 1): (2, []),
    ("recusado.exemplo.test", 1): (5, []),
    ("grande.exemplo.test", 16): (0, [record(16, b"\xc8" + b"x" * 200)] * 6),
}


def answer(query: bytes, udp: bool) -> bytes | None:
    position, labels = 12, []
    while query[position]:
        size = query[position]
        labels.append(query[position + 1 : position + 1 + size].decode())
        position += 1 + size
    question = query[12 : position + 5]
    kind = struct.unpack(">H", question[-4:-2])[0]
    key = (".".join(labels), kind)
    if key[0] == "mudo.exemplo.test":
        return None
    if key[0] == "lento.exemplo.test":
        time.sleep(1.2)
        code, records = 0, [record(1, b"\x0a\x01\x02\x04")]
    else:
        code, records = ANSWERS[key]
    truncated = udp and sum(map(len, records)) > 500
    records = [] if truncated else records
    flags = 0x8180 | code | (0x0200 if truncated else 0)
    return query[:2] + struct.pack(">HHHHH", flags, 1, len(records), 0, 0) + question + b"".join(records)


def dns_servers(address: str) -> None:
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind((address, 53))
    tcp = socket.create_server((address, 53))

    def serve_udp() -> None:
        while True:
            query, peer = udp.recvfrom(4096)
            reply = answer(query, True)
            if reply:
                udp.sendto(reply, peer)

    def serve_tcp() -> None:
        while True:
            connection, _ = tcp.accept()
            with connection:
                size = struct.unpack(">H", connection.recv(2))[0]
                reply = answer(connection.recv(size), False)
                assert reply is not None
                # Prefixo e mensagem em segmentos separados: exige remontagem.
                connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                connection.sendall(struct.pack(">H", len(reply)))
                time.sleep(0.01)
                connection.sendall(reply)

    for target in (serve_udp, serve_tcp):
        threading.Thread(target=target, daemon=True).start()


def ask(address: str, ident: int, text: str, kind: int, *, tcp: bool = False) -> None:
    query = struct.pack(">HHHHHH", ident, 0x0100, 1, 0, 0, 0) + name(text) + struct.pack(">HH", kind, 1)
    TRUTH["dns"].append({"id": ident, "name": text, "type": kind, "transport": "tcp" if tcp else "udp"})
    if tcp:
        with socket.create_connection((address, 53), timeout=3) as connection:
            connection.sendall(struct.pack(">H", len(query)) + query)
            while connection.recv(4096):
                pass
        return
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(2 if text != "mudo.exemplo.test" else 0.1)
        client.sendto(query, (address, 53))
        try:
            client.recv(4096)
        except TimeoutError:
            pass


# -- HTTP ---------------------------------------------------------------------


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_args: object) -> None:
        pass

    def reply(self, code: int, body: bytes, kind: str = "text/plain") -> None:
        self.send_response(code)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path == "/chunked":
            self.send_response(200)
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for index in range(5):
                part = bytes([65 + index]) * 700
                self.wfile.write(b"%x\r\n%s\r\n" % (len(part), part))
                time.sleep(0.01)
            self.wfile.write(b"0\r\n\r\n")
        elif self.path == "/erro":
            self.reply(503, b"indisponivel")
        elif self.path == "/ausente":
            self.reply(404, b"nao existe")
        elif self.path == "/cortado":
            self.send_response(200)
            self.send_header("Content-Length", "5000")
            self.end_headers()
            self.wfile.write(b"z" * 100)
            self.close_connection = True
        elif self.path == "/grande":
            self.reply(200, bytes(range(256)) * 400, "application/octet-stream")
        else:
            self.reply(200, b"ola")

    do_HEAD = do_GET

    def do_POST(self) -> None:
        body = self.rfile.read(int(self.headers["Content-Length"]))
        self.reply(201, hashlib.sha256(body).hexdigest().encode())


def http_traffic(address: str) -> None:
    server = ThreadingHTTPServer((address, 80), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    connection = http.client.HTTPConnection(address, 80, timeout=5)
    for method, path, body in (("GET", "/", None), ("GET", "/chunked", None),
                               ("HEAD", "/grande", None), ("GET", "/grande", None),
                               ("POST", "/envio", b"k=v&" * 1000), ("GET", "/ausente", None),
                               ("GET", "/erro", None)):
        connection.request(method, path, body)
        response = connection.getresponse()
        data = response.read()
        TRUTH["http"].append({"method": method, "path": path, "status": response.status,
                              "body_bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()})
    connection.close()
    cut = http.client.HTTPConnection(address, 80, timeout=5)
    cut.request("GET", "/cortado")
    response = cut.getresponse()
    try:
        response.read()
    except http.client.IncompleteRead as exc:
        TRUTH["http"].append({"method": "GET", "path": "/cortado", "status": response.status,
                              "body_bytes": len(exc.partial), "sha256": None})
    cut.close()


# -- TLS ----------------------------------------------------------------------


def certificate(folder: str, label: str, host: str, *dates: str) -> tuple[str, str]:
    key, cert = os.path.join(folder, label + ".key"), os.path.join(folder, label + ".crt")
    request = os.path.join(folder, label + ".csr")
    extension = os.path.join(folder, label + ".ext")
    with open(extension, "w", encoding="ascii") as handle:
        handle.write(f"subjectAltName=DNS:{host},DNS:*.curinga.test,IP:10.9.0.1\n")
    quiet = {"check": True, "stderr": subprocess.DEVNULL, "stdout": subprocess.DEVNULL}
    subprocess.run(["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", key,
                    "-out", request, "-subj", f"/O=Laboratorio/CN={host}"], **quiet)
    if dates:  # validade no passado exige o modo "ca"
        database = os.path.join(folder, "ca.db")
        open(database, "w", encoding="ascii").close()
        config = os.path.join(folder, "ca.cnf")
        with open(config, "w", encoding="ascii") as handle:
            handle.write(f"[ca]\ndefault_ca=x\n[x]\ndatabase={database}\nnew_certs_dir={folder}\n"
                         "rand_serial=yes\ndefault_md=sha256\npolicy=p\n[p]\nO=optional\nCN=supplied\n")
        subprocess.run(["openssl", "ca", "-batch", "-config", config, "-selfsign", "-in", request,
                        "-keyfile", key, "-out", cert, "-extfile", extension, "-notext",
                        "-startdate", dates[0], "-enddate", dates[1]], **quiet)
    else:
        subprocess.run(["openssl", "x509", "-req", "-in", request, "-signkey", key, "-out", cert,
                        "-days", "3650", "-extfile", extension], **quiet)
    return cert, key


def tls_session(address: str, port: int, label: str, files: tuple[str, str], *, host: str,
                version: ssl.TLSVersion, trust: bool = True, resume: bool = False,
                client_minimum: ssl.TLSVersion | None = None) -> None:
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(*files)
    server.minimum_version = ssl.TLSVersion.TLSv1_2
    server.maximum_version = version
    server.set_alpn_protocols(["http/1.1"])
    listener = socket.create_server((address, port))

    def serve() -> None:
        while True:
            raw, _ = listener.accept()
            try:
                with server.wrap_socket(raw, server_side=True) as connection:
                    connection.sendall(connection.recv(4096) * 3)
                    connection.unwrap()
            except (OSError, ssl.SSLError):
                raw.close()

    threading.Thread(target=serve, daemon=True).start()
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client.set_alpn_protocols(["h2", "http/1.1"])
    if client_minimum:
        client.minimum_version = client_minimum
    if trust:
        client.check_hostname = False
        client.verify_mode = ssl.CERT_NONE
    session = None
    for attempt in range(2 if resume else 1):
        entry = {"case": label, "host": host, "port": port, "version": None, "cipher": None,
                 "alpn": None, "resumed": False, "error": None}
        try:
            with socket.create_connection((address, port), timeout=5) as raw:
                with client.wrap_socket(raw, server_hostname=host, session=session) as connection:
                    connection.sendall(b"segredo de teste" * 20)
                    while connection.recv(4096):
                        pass
                    session = connection.session
                    cipher = connection.cipher()
                    entry.update(version=connection.version(), cipher=cipher and cipher[0],
                                 alpn=connection.selected_alpn_protocol(),
                                 resumed=connection.session_reused)
        except (OSError, ssl.SSLError) as exc:
            entry["error"] = type(exc).__name__
        TRUTH["tls"].append(entry)
        time.sleep(0.05)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("output")
    args = parser.parse_args()
    address = "10.9.0.1"
    for command in ("ip link set lo up", "ip link set lo mtu 1500", f"ip addr add {address}/24 dev lo",
                    "ip addr add 2001:db8:9::1/64 dev lo nodad"):
        subprocess.run(command.split(), check=True)
    subprocess.run("ethtool -K lo tso off gso off gro off".split(), check=False,
                   stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
    capture = subprocess.Popen(["tcpdump", "-Z", "root", "-i", "lo", "-U", "-B", "16384", "-w",
                                args.output, "ip or ip6 or arp"], stderr=subprocess.DEVNULL)
    time.sleep(1)
    dns_servers(address)
    for ident, (text, kind) in enumerate([
            ("www.exemplo.test", 1), ("www.exemplo.test", 28), ("exemplo.test", 15),
            ("exemplo.test", 16), ("nada.exemplo.test", 1), ("quebrado.exemplo.test", 1),
            ("recusado.exemplo.test", 1), ("lento.exemplo.test", 1), ("mudo.exemplo.test", 1),
            ("grande.exemplo.test", 16)], 0x1000):
        ask(address, ident, text, kind)
    ask(address, 0x2000, "grande.exemplo.test", 16, tcp=True)
    http_traffic(address)
    with tempfile.TemporaryDirectory() as folder:
        good = certificate(folder, "bom", "seguro.test")
        old = certificate(folder, "velho", "vencido.test", "20200101000000Z", "20210101000000Z")
        v12, v13 = ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3
        tls_session(address, 443, "tls12", good, host="seguro.test", version=v12, resume=True)
        tls_session(address, 8443, "tls13", good, host="seguro.test", version=v13, resume=True)
        tls_session(address, 9443, "expired", old, host="vencido.test", version=v12)
        tls_session(address, 9444, "name", good, host="outro.test", version=v12)
        tls_session(address, 9445, "untrusted12", good, host="seguro.test", version=v12, trust=False)
        tls_session(address, 9446, "untrusted13", good, host="seguro.test", version=v13, trust=False)
        tls_session(address, 9447, "no_version", good, host="seguro.test", version=v12,
                    client_minimum=v13)
    # Porta UDP fechada: ICMP e ICMPv6 "port unreachable"; porta TCP fechada: RST.
    for family, target in ((socket.AF_INET, address), (socket.AF_INET6, "2001:db8:9::1")):
        with socket.socket(family, socket.SOCK_DGRAM) as probe:
            probe.sendto(b"ola", (target, 4444))
        with socket.socket(family) as probe:
            probe.connect_ex((target, 4445))
    time.sleep(1)
    capture.terminate()
    capture.wait(5)
    with open(args.output + ".json", "w", encoding="utf-8") as handle:
        json.dump(TRUTH, handle, ensure_ascii=False, indent=1)


if __name__ == "__main__":
    main()
