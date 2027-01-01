"""Gera as capturas de C01, C02 e C03 (TCP IPv4/IPv6, com e sem degradação).

A mesma ideia de ``tests/tools/generate_tcp_captures.py`` (pilha TCP real do
kernel, em loopback, dentro de um namespace isolado, degradada por
``tc netem``, com SHA-256 dos bytes enviados como verdade de campo) — mas
orquestrada aqui, não chamando o script: ``tcpdump -Z root`` falha ao tentar
ceder privilégio dentro de um namespace de usuário sem privilégio real
(`PermissionError` ao sinalizar o processo depois para encerrar a captura —
ver DIARIO.md, DESVIO-002). A captura usa AF_PACKET direto (mesma técnica já
validada em M2/V), sem esse problema.

Tem de rodar dentro de ``unshare -Urn``:

    unshare -Urn python3 gerador_c_tcp.py FAMILIA SEMENTE SAIDA.pcap
"""

from __future__ import annotations

import hashlib
import json
import random
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from comum import iniciar_captura_af_packet  # noqa: E402

PORTA_SERVIDOR = 8080


def _ip(*args: str) -> None:
    subprocess.run(["ip", *args], check=True, capture_output=True)


def _tc(*args: str) -> None:
    subprocess.run(["tc", *args], check=True, capture_output=True)


def parametros(familia: str, semente: int) -> dict:
    gerador = random.Random(semente)
    conexoes = gerador.randint(2, 8)
    max_bytes = gerador.randint(5_000, 80_000)
    if familia == "C01":
        return {"netem": None, "conexoes": conexoes, "max_bytes": max_bytes, "ipv6": False,
               "slow_reader": False}
    if familia == "C02":
        perda = gerador.uniform(1, 8)
        reordenacao = gerador.uniform(5, 25)
        return {"netem": f"delay 3ms loss {perda:.1f}% reorder {reordenacao:.0f}% 50% duplicate 1%",
               "conexoes": conexoes, "max_bytes": max_bytes, "ipv6": False,
               "slow_reader": gerador.random() < 0.3}
    if familia == "C03":
        com_degradacao = semente % 2 == 0
        netem = "delay 3ms loss 3% reorder 15% 50%" if com_degradacao else None
        return {"netem": netem, "conexoes": conexoes, "max_bytes": max_bytes, "ipv6": True,
               "slow_reader": False}
    raise ValueError(f"família não suportada por este gerador: {familia}")


def gerar(familia: str, semente: int, saida: Path) -> dict:
    p = parametros(familia, semente)
    _ip("link", "set", "lo", "mtu", "1500", "up")
    if p["netem"]:
        _tc("qdisc", "add", "dev", "lo", "root", "netem", *p["netem"].split())
    subprocess.run(["ethtool", "-K", "lo", "tso", "off", "gso", "off", "gro", "off"],
                   check=False, capture_output=True)

    familia_socket, endereco = (socket.AF_INET6, "::1") if p["ipv6"] else (socket.AF_INET, "127.0.0.1")
    servidor = socket.socket(familia_socket)
    if p["slow_reader"]:
        servidor.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    servidor.bind((endereco, PORTA_SERVIDOR))
    servidor.listen(64)

    def atender(conexao: socket.socket) -> None:
        recebido = b""
        if p["slow_reader"]:
            time.sleep(1.5)
        while bloco := conexao.recv(65536):
            recebido += bloco
        conexao.sendall(recebido[::-1])
        conexao.close()

    def aceitar() -> None:
        while True:
            try:
                conexao, _ = servidor.accept()
            except OSError:
                return
            threading.Thread(target=atender, args=(conexao,), daemon=True).start()

    thread_aceitar = threading.Thread(target=aceitar, daemon=True)
    thread_aceitar.start()

    verdade: dict = {}

    def cliente(semente_conexao: int) -> None:
        gerador = random.Random(semente_conexao)
        dados = gerador.randbytes(gerador.randint(p["max_bytes"] // 4, p["max_bytes"]))
        with socket.create_connection((endereco, PORTA_SERVIDOR)) as conexao:
            porta = conexao.getsockname()[1]
            conexao.sendall(dados)
            conexao.shutdown(socket.SHUT_WR)
            resposta = b""
            while bloco := conexao.recv(65536):
                resposta += bloco
        assert resposta == dados[::-1]
        verdade[porta] = {"bytes": len(dados),
                          "client_to_server_sha256": hashlib.sha256(dados).hexdigest(),
                          "server_to_client_sha256": hashlib.sha256(resposta).hexdigest()}

    def gerar_trafego() -> None:
        clientes = [threading.Thread(target=cliente, args=(s,)) for s in range(p["conexoes"])]
        for t in clientes:
            t.start()
        for t in clientes:
            t.join()

    # Captura tem de estar pronta (socket já vinculado) ANTES de iniciar o
    # tráfego — ver DESVIO-007 em DIARIO.md: começar o tráfego primeiro e só
    # depois abrir a captura é uma corrida que pode perder tudo.
    captura = iniciar_captura_af_packet("lo", bpf_porta_tcp=PORTA_SERVIDOR)
    thread_trafego = threading.Thread(target=gerar_trafego, daemon=True)
    thread_trafego.start()
    thread_trafego.join(timeout=p["conexoes"] * 2 + 10)
    resultado_captura = captura.finalizar(saida, espera_final_s=1.5)  # FIN/ACK atravessando o netem

    saida.with_suffix(saida.suffix + ".json").write_text(
        json.dumps({"netem": p["netem"], "server_port": PORTA_SERVIDOR, "connections": verdade,
                   "kernel_tp_drops": resultado_captura.get("kernel_tp_drops")},
                  indent=2, sort_keys=True), encoding="utf-8")
    return {"packets": resultado_captura.get("packets", 0), "conexoes": p["conexoes"],
           "kernel_tp_drops": resultado_captura.get("kernel_tp_drops"),
           "parametros": {k: v for k, v in p.items()}}


if __name__ == "__main__":
    familia_arg, semente_arg, saida_arg = sys.argv[1:4]
    resultado = gerar(familia_arg, int(semente_arg), Path(saida_arg))
    print(json.dumps(resultado, default=str))
