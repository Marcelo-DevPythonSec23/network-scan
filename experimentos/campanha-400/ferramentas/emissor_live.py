"""Emite quadros sintéticos numa interface real (par veth), em taxa controlada.

Roda como processo separado do NEXUS (``taskset`` fixa o núcleo), para que
emissor e monitor não disputem CPU/GIL entre si e a medida de taxa não saia
errada (ver PROTOCOLO.md, seção 3.2).

Os quadros reaproveitam os cenários de ``gerador_m1.py`` (mesmos montadores
de ``benchmarks/traffic_benchmark.py``): a MAC de origem/destino neles é
fixa e fictícia, mas isso não importa para um par veth — o par entrega o
quadro ao lado oposto independente do endereço MAC (confirmado por teste
direto, ver DIARIO.md).

    python3 emissor_live.py INTERFACE CENARIO TAXA_PPS DURACAO_S SEMENTE
"""

from __future__ import annotations

import json
import random
import socket
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from gerador_m1 import GERADORES  # noqa: E402


def gerar_quadros_perfil(perfil: str, total: int, semente: int) -> list[bytes]:
    if perfil == "udp":
        gerador = random.Random(semente)
        cabecalho = b"\x02\0\0\0\0\x01\x02\0\0\0\0\x02\x08\0"
        return [cabecalho + gerador.randbytes(180) for _ in range(total)]
    if perfil in GERADORES:
        return GERADORES[perfil](total, semente)
    raise ValueError(f"perfil/cenário desconhecido: {perfil}")


def main() -> None:
    interface, cenario, taxa_txt, duracao_txt, semente_txt = sys.argv[1:6]
    taxa, duracao, semente = float(taxa_txt), float(duracao_txt), int(semente_txt)
    total = max(1, round(taxa * duracao))
    quadros = gerar_quadros_perfil(cenario, total, semente)

    tx = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    tx.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 8 * 1024 * 1024)
    tx.bind((interface, 0))

    inicio = time.monotonic()
    for indice, quadro in enumerate(quadros):
        tx.send(quadro)
        devido = inicio + indice / taxa
        atraso = devido - time.monotonic()
        if atraso > 0:
            time.sleep(atraso)
    duracao_real = time.monotonic() - inicio
    print(json.dumps({"enviados": len(quadros), "segundos_reais": duracao_real,
                      "taxa_real_pps": len(quadros) / duracao_real if duracao_real > 0 else None,
                      "taxa_alvo_pps": taxa, "alvo_nao_atingido": abs(
                          (len(quadros) / duracao_real if duracao_real > 0 else 0) - taxa) > 0.02 * taxa}))


if __name__ == "__main__":
    main()
