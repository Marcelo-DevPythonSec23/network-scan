"""Gera as capturas sintéticas de M1 (leitura de arquivo).

Reaproveita os montadores de quadro de ``benchmarks/traffic_benchmark.py``
(``_connection``, ``_interleave``) em vez de recriá-los — só a escala (número
de quadros por cenário) é nova, parametrizada por ``tamanho``.

``tamanho`` é o alvo nominal de pacotes (10 mil / 50 mil / 200 mil); o valor
realmente gravado (``packets`` no retorno) é o dado medido e pode diferir em
até ~10% por causa do arredondamento de quadros de controle por fluxo — isso é
esperado e registrado, não um erro do gerador.
"""

from __future__ import annotations

import random
import sys
from pathlib import Path

RAIZ_REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(RAIZ_REPO))

from benchmarks.traffic_benchmark import _connection, _interleave  # noqa: E402

from comum import escrever_pcap  # noqa: E402


def quadros_um_fluxo(tamanho: int, semente: int) -> list[bytes]:
    # _connection(n, segments, size, gen) produz ~1.5*segments + 6 quadros.
    segmentos = max(1, round((tamanho - 6) / 1.5))
    return _connection(0, segmentos, 1448, random.Random(semente))


def quadros_pacotes_pequenos(tamanho: int, semente: int) -> list[bytes]:
    fluxos = 40
    segmentos_por_fluxo = max(1, round((tamanho / fluxos - 6) / 1.5))
    gerador = random.Random(semente)
    conexoes = [_connection(indice, segmentos_por_fluxo, 16, gerador) for indice in range(fluxos)]
    return _interleave(conexoes, gerador)


def quadros_muitos_fluxos(tamanho: int, semente: int) -> list[bytes]:
    # cada conexao curta (2 segmentos) produz ~9 quadros.
    fluxos = max(1, round(tamanho / 9))
    gerador = random.Random(semente)
    conexoes = [_connection(indice, 2, 200, gerador) for indice in range(fluxos)]
    return _interleave(conexoes, gerador)


def quadros_degradado(tamanho: int, semente: int) -> list[bytes]:
    """5% de reenvios e 10% de trocas de ordem; nenhum byte é perdido de verdade
    (replicação/troca de quadros já transmitidos, não perda)."""
    fluxos = 50
    segmentos_por_fluxo = max(1, round((tamanho / fluxos - 6) / 1.5))
    gerador = random.Random(semente)
    conexoes = [_connection(indice, segmentos_por_fluxo, 1000, gerador) for indice in range(fluxos)]
    quadros = _interleave(conexoes, gerador)
    saida: list[bytes] = []
    for quadro in quadros:
        saida.append(quadro)
        if gerador.random() < 0.05:
            saida.append(saida[-gerador.randint(1, min(200, len(saida)))])
        if len(saida) > 5 and gerador.random() < 0.10:
            outro = gerador.randint(2, 5)
            saida[-1], saida[-outro] = saida[-outro], saida[-1]
    return saida


GERADORES = {
    "um_fluxo": quadros_um_fluxo,
    "pacotes_pequenos": quadros_pacotes_pequenos,
    "muitos_fluxos": quadros_muitos_fluxos,
    "degradado": quadros_degradado,
}


def gerar(cenario: str, tamanho: int, semente: int, destino: Path) -> dict:
    quadros = GERADORES[cenario](tamanho, semente)
    return escrever_pcap(destino, quadros)


if __name__ == "__main__":
    import argparse

    analisador = argparse.ArgumentParser()
    analisador.add_argument("cenario", choices=list(GERADORES))
    analisador.add_argument("tamanho", type=int)
    analisador.add_argument("semente", type=int)
    analisador.add_argument("destino")
    argumentos = analisador.parse_args()
    resultado = gerar(argumentos.cenario, argumentos.tamanho, argumentos.semente,
                      Path(argumentos.destino))
    print(resultado)
