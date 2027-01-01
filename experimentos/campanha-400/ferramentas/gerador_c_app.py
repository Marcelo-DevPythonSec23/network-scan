"""Gera as capturas de C04 (DNS), C05 (HTTP) e C06 (TLS).

Reaproveita as funções de baixo nível de
``tests/tools/generate_app_captures.py`` (``ask``, ``dns_servers``,
``http_traffic``, ``certificate``, ``tls_session``) via import — sem rodar
o script inteiro, porque o ``main()`` dele usa ``tcpdump -Z root``, que tem
o mesmo problema de permissão em namespace sem privilégio real descrito em
DIARIO.md (DESVIO-002). Captura com ``comum.capturar_af_packet``.

A variedade entre as 40 capturas de cada família vem da semente: quais
consultas DNS são repetidas, quantas requisições HTTP, se o certificado TLS
está vencido/válido, TLS 1.2 vs 1.3.

    unshare -Urn python3 gerador_c_app.py FAMILIA SEMENTE SAIDA.pcap
"""

from __future__ import annotations

import json
import random
import ssl
import sys
import tempfile
import threading
import time
from pathlib import Path

RAIZ_REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(RAIZ_REPO))
sys.path.insert(0, str(Path(__file__).resolve().parent))

sys.path.insert(0, str(RAIZ_REPO / "tests" / "tools"))
import generate_app_captures as gac  # noqa: E402

from comum import iniciar_captura_af_packet  # noqa: E402

ENDERECO = "127.0.0.3"  # endereço de loopback distinto, para não colidir com outros testes


def _preparar_interface() -> None:
    import subprocess
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True, capture_output=True)


def gerar_c04(semente: int, saida: Path) -> dict:
    """DNS: reenvia algumas consultas conhecidas do gerador, variando a ordem
    e quais se repetem, conforme a semente."""
    _preparar_interface()
    gac.dns_servers(ENDERECO)
    consultas = [
        ("www.exemplo.test", 1), ("www.exemplo.test", 28), ("exemplo.test", 15),
        ("exemplo.test", 16), ("nada.exemplo.test", 1), ("quebrado.exemplo.test", 1),
        ("recusado.exemplo.test", 1), ("grande.exemplo.test", 16),
    ]
    gerador = random.Random(semente)
    ordem = consultas * gerador.randint(1, 3)
    gerador.shuffle(ordem)
    gac.TRUTH["dns"].clear()

    def enviar() -> None:
        for indice, (nome, tipo) in enumerate(ordem, start=0x3000):
            tcp = gerador.random() < 0.2
            gac.ask(ENDERECO, indice, nome, tipo, tcp=tcp)

    # Ver DESVIO-007 em DIARIO.md: a captura tem de estar pronta antes do
    # tráfego começar, senão pode perder tudo.
    captura = iniciar_captura_af_packet("lo", bpf_porta_tcp=53)
    thread = threading.Thread(target=enviar, daemon=True)
    thread.start()
    thread.join(timeout=max(5.0, len(ordem) * 0.1 + 3))
    resultado = captura.finalizar(saida, espera_final_s=0.5)
    saida.with_suffix(saida.suffix + ".json").write_text(
        json.dumps(gac.TRUTH["dns"], indent=1), encoding="utf-8")
    return {"packets": resultado["packets"], "kernel_tp_drops": resultado.get("kernel_tp_drops"),
           "consultas": len(ordem)}


def gerar_c05(semente: int, saida: Path) -> dict:
    """HTTP/1.1: mesma sequência de rotas do gerador original, repetida/
    embaralhada conforme a semente."""
    _preparar_interface()
    gerador = random.Random(semente)
    gac.TRUTH["http"].clear()

    def enviar() -> None:
        for _ in range(gerador.randint(1, 3)):
            gac.http_traffic(ENDERECO)

    captura = iniciar_captura_af_packet("lo", bpf_porta_tcp=80)
    thread = threading.Thread(target=enviar, daemon=True)
    thread.start()
    thread.join(timeout=8)
    resultado = captura.finalizar(saida, espera_final_s=0.5)
    saida.with_suffix(saida.suffix + ".json").write_text(
        json.dumps(gac.TRUTH["http"], indent=1), encoding="utf-8")
    return {"packets": resultado["packets"], "kernel_tp_drops": resultado.get("kernel_tp_drops"),
           "rodadas": len(gac.TRUTH["http"])}


def gerar_c06(semente: int, saida: Path) -> dict:
    """TLS: handshakes variando versão, validade do certificado e confiança,
    conforme a semente."""
    _preparar_interface()
    gerador = random.Random(semente)
    gac.TRUTH["tls"].clear()
    v12, v13 = ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3
    versao = v13 if gerador.random() < 0.5 else v12
    vencido = gerador.random() < 0.3
    confia = gerador.random() < 0.85

    def enviar() -> None:
        with tempfile.TemporaryDirectory() as pasta:
            if vencido:
                arquivos = gac.certificate(pasta, "c", "host.test", "20200101000000Z",
                                           "20210101000000Z")
            else:
                arquivos = gac.certificate(pasta, "c", "host.test")
            gac.tls_session(ENDERECO, 9443, "c", arquivos, host="host.test", version=versao,
                            trust=confia, resume=gerador.random() < 0.5)

    captura = iniciar_captura_af_packet("lo", bpf_porta_tcp=9443)
    thread = threading.Thread(target=enviar, daemon=True)
    thread.start()
    thread.join(timeout=8)
    resultado = captura.finalizar(saida, espera_final_s=0.5)
    saida.with_suffix(saida.suffix + ".json").write_text(
        json.dumps(gac.TRUTH["tls"], indent=1), encoding="utf-8")
    return {"packets": resultado["packets"], "kernel_tp_drops": resultado.get("kernel_tp_drops"),
           "sessoes": len(gac.TRUTH["tls"]),
           "versao": str(versao), "vencido": vencido, "confia": confia}


GERADORES = {"C04": gerar_c04, "C05": gerar_c05, "C06": gerar_c06}


if __name__ == "__main__":
    familia_arg, semente_arg, saida_arg = sys.argv[1:4]
    resultado = GERADORES[familia_arg](int(semente_arg), Path(saida_arg))
    print(json.dumps(resultado, default=str))
