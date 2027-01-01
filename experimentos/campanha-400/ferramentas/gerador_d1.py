"""Gera as 64 capturas-base de D1 (32 com anomalia em 8 regras × 4 réplicas,
32 só com tráfego normal em 8 perfis × 4 réplicas) e aplica os 5 níveis de
perda com o MESMO sorteio (pareado: o pacote removido a 1% também some a
5%, 10% e 20%).

Reaproveita os construtores de pacote de ``experiments/fixtures.py``
(``conversation``, ``rows``, ``dns``, ``http_request``/``response``) e as
sequências de quadro já usadas em ``experiments/faults.py`` para as mesmas
8 regras — adaptadas aqui para variar IP/porta por sessão via
``conversation(numero, ...)``, porque ``experiments.faults.rule_frames``
não é parametrizado por sessão (produz sempre um único cenário fixo).

    python3 gerador_d1.py BASE_TIPO SEMENTE SAIDA_SEM_PERDA.pcap
"""

from __future__ import annotations

import dataclasses
import json
import random
import struct
import sys
from pathlib import Path

RAIZ_REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(RAIZ_REPO))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from experiments.fixtures import (  # noqa: E402
    ACK, CLIENT, FIN, PSH, RST, SERVER, SYN, conversation, dns, http_request, http_response, rows,
    udp,
)

from comum import escrever_pcap  # noqa: E402

REGRAS = ("tcp.connection_refused", "tcp.no_syn_ack", "tcp.retransmission", "tcp.zero_window",
         "tcp.overlap_conflict", "dns.no_response", "dns.servfail", "http.server_error")
PERFIS_NORMAIS = ("keep_alive", "meio_fechamento_legitimo", "cliente_lento", "rajada",
                  "reordenacao_leve", "handshake_lento", "dns_repetido_legitimo", "conexao_curta")


# -- uma sessão por regra, parametrizada por número (porta/IP variam) ----------------

def _sessao_tcp(regra: str, numero: int, positivo: bool) -> list[tuple[float, bytes]]:
    talk = conversation(numero, 80)
    if regra == "tcp.connection_refused":
        if positivo:
            talk.add("c", SYN).add("s", RST | ACK, seq=0)
        else:
            talk.open().add("s", RST | ACK)
    elif regra == "tcp.no_syn_ack":
        if positivo:
            talk.add("c", SYN).add("c", SYN, seq=1000)
        else:
            talk.open().client(b"a").close()
    elif regra == "tcp.retransmission":
        if positivo:
            talk.open().client(b"abc").add("c", PSH | ACK, b"abc", seq=1001).add("s", ACK).close()
        else:
            talk.open().client(b"abc").close()
    elif regra == "tcp.zero_window":
        if positivo:
            talk.open().client(b"a").add("s", ACK, window=0)
        else:
            talk.open().client(b"a").add("s", ACK)
    elif regra == "tcp.overlap_conflict":
        if positivo:
            talk.open().client(b"abc").add("c", PSH | ACK, b"aXc", seq=1001)
        else:
            talk.open().client(b"abc").add("c", PSH | ACK, b"abc", seq=1001)
    else:
        raise ValueError(regra)
    return rows(talk.packets)


def _sessao_dns(regra: str, numero: int, positivo: bool) -> list[tuple[float, bytes]]:
    cliente, servidor_porta = 1024 + numero % 60000, 53
    ident = numero % 65536
    consulta = dns(ident, f"d{numero}.test")
    inicio = 1000.0 + numero * 0.01
    linhas = [(inicio, udp(consulta, cliente, servidor_porta, CLIENT, SERVER))]
    if regra == "dns.no_response":
        if not positivo:
            linhas.append((inicio + 0.01, udp(dns(ident, f"d{numero}.test", response=True, code=0),
                                              servidor_porta, cliente, SERVER, CLIENT)))
    elif regra == "dns.servfail":
        codigo = 2 if positivo else 0
        linhas.append((inicio + 0.01, udp(dns(ident, f"d{numero}.test", response=True, code=codigo),
                                          servidor_porta, cliente, SERVER, CLIENT)))
    else:
        raise ValueError(regra)
    linhas.append((inicio + 10.0, udp(b"z", 5000, 5001)))  # além do timeout de DNS
    return linhas


def _sessao_http(regra: str, numero: int, positivo: bool) -> list[tuple[float, bytes]]:
    talk = conversation(numero, 80).open()
    talk.client(http_request())
    if regra == "http.server_error":
        resposta = http_response(500) if positivo else http_response(404)
        talk.time += 0.02
        talk.server(resposta)
    else:
        raise ValueError(regra)
    talk.close()
    return rows(talk.packets)


def sessao(regra: str, numero: int, positivo: bool) -> list[tuple[float, bytes]]:
    if regra.startswith("tcp."):
        return _sessao_tcp(regra, numero, positivo)
    if regra.startswith("dns."):
        return _sessao_dns(regra, numero, positivo)
    if regra.startswith("http."):
        return _sessao_http(regra, numero, positivo)
    raise ValueError(regra)


# -- perfis "normais" (parecem anômalos, mas não são) --------------------------------

def _sessao_perfil(perfil: str, numero: int) -> list[tuple[float, bytes]]:
    talk = conversation(numero, 80)
    if perfil == "keep_alive":
        talk.open().client(b"a")
        talk.add("c", ACK, seq=talk.seq["c"] - 1, ack=talk.seq["s"]).add("s", ACK)
        talk.close()
    elif perfil == "meio_fechamento_legitimo":
        talk.open().client(b"a").add("c", FIN | ACK)  # FIN|ACK do cliente, servidor ainda manda dado
        talk.add("s", PSH | ACK, b"ainda respondendo").add("s", FIN | ACK).add("c", ACK)
    elif perfil == "cliente_lento":
        talk.open()
        talk.time += 1.8
        talk.client(b"a").close()
    elif perfil == "rajada":
        talk.open()
        for _ in range(8):
            talk.client(b"x")
        talk.close()
    elif perfil == "reordenacao_leve":
        # seq correto e contíguo (sem lacuna); só troca o INSTANTE de chegada
        # dos dois últimos segmentos de dados, sem tocar no número de
        # sequência nem nos bytes — reordenação de rede de verdade não
        # inventa nem omite dado, só muda a ordem de chegada.
        talk.open().client(b"abc").add("c", PSH | ACK, b"def").add("c", PSH | ACK, b"ghi")
        talk.close()
        indice_def, indice_ghi = len(talk.packets) - 5, len(talk.packets) - 4
        pacote_def, pacote_ghi = talk.packets[indice_def], talk.packets[indice_ghi]
        talk.packets[indice_def] = dataclasses.replace(
            pacote_def, timestamp_sec=pacote_ghi.timestamp_sec, timestamp_usec=pacote_ghi.timestamp_usec)
        talk.packets[indice_ghi] = dataclasses.replace(
            pacote_ghi, timestamp_sec=pacote_def.timestamp_sec, timestamp_usec=pacote_def.timestamp_usec)
    elif perfil == "handshake_lento":
        talk.add("c", SYN)
        talk.time += 0.6  # abaixo do limiar de 1.0s (tcp.slow_handshake não deve disparar)
        talk.add("s", SYN | ACK).add("c", ACK).client(b"a").close()
    elif perfil == "dns_repetido_legitimo":
        return _sessao_dns_repetida(numero, repeticoes=2)  # abaixo do limiar de 3
    elif perfil == "conexao_curta":
        talk.open().close()
    else:
        raise ValueError(perfil)
    return rows(talk.packets)


def _sessao_dns_repetida(numero: int, repeticoes: int) -> list[tuple[float, bytes]]:
    cliente = 1024 + numero % 60000
    ident = numero % 65536
    linhas = []
    for indice in range(repeticoes):
        linhas.append((1000.0 + numero * 0.01 + indice * 0.001,
                       udp(dns(ident, f"d{numero}.test"), cliente, 53, CLIENT, SERVER)))
    linhas.append((1000.0 + numero * 0.01 + 0.05,
                   udp(dns(ident, f"d{numero}.test", response=True), 53, cliente, SERVER, CLIENT)))
    linhas.append((1000.0 + numero * 0.01 + 10.0, udp(b"z", 5000, 5001)))  # além do timeout de DNS
    return linhas


# -- montagem da base e perda pareada --------------------------------------------------

def construir_base(tipo_base: dict, semente: int) -> tuple[list[tuple[float, bytes]], dict]:
    """``tipo_base``: {"tipo": "anomalia", "regra": ...} ou {"tipo": "normal", "perfil": ...}."""
    gerador = random.Random(semente)
    sessoes: list[list[tuple[float, bytes]]] = []
    verdade_sessoes: list[dict] = []
    if tipo_base["tipo"] == "anomalia":
        regra = tipo_base["regra"]
        indices_positivos = set(gerador.sample(range(40), 10))
        for numero in range(40):
            positivo = numero in indices_positivos
            sessoes.append(sessao(regra, numero, positivo))
            verdade_sessoes.append({"numero": numero, "regra": regra, "ocorreu": positivo})
    else:
        perfil = tipo_base["perfil"]
        for numero in range(40):
            sessoes.append(_sessao_perfil(perfil, numero))
            verdade_sessoes.append({"numero": numero, "perfil": perfil, "ocorreu": False})
    # entrelaça por tempo (cada sessão já tem seu próprio relógio por número)
    quadros_com_origem = [(tempo, quadro, indice_sessao) for indice_sessao, sessao_frames in
                          enumerate(sessoes) for tempo, quadro in sessao_frames]
    quadros_com_origem.sort(key=lambda item: item[0])
    return quadros_com_origem, {"sessoes": verdade_sessoes}


def sortear_ranking_perda(total_quadros: int, semente: int) -> list[int]:
    """Uma permutação fixa de índices — os primeiros ``k`` dela são removidos a
    cada nível de perda, então 1% é subconjunto de 5%, que é subconjunto de
    10%, que é subconjunto de 20% (pareado, como pede o protocolo)."""
    gerador = random.Random(semente)
    indices = list(range(total_quadros))
    gerador.shuffle(indices)
    return indices


def aplicar_nivel_perda(quadros_com_origem: list[tuple[float, bytes, int]], ranking: list[int],
                        percentual: int) -> list[tuple[float, bytes, int]]:
    removidos = set(ranking[: round(len(quadros_com_origem) * percentual / 100)])
    return [item for indice, item in enumerate(quadros_com_origem) if indice not in removidos]


def gerar(tipo_base: dict, semente: int, saida_base: Path) -> dict:
    quadros_com_origem, verdade = construir_base(tipo_base, semente)
    ranking = sortear_ranking_perda(len(quadros_com_origem), semente)
    resultados = {}
    for percentual in (0, 1, 5, 10, 20):
        filtrados = aplicar_nivel_perda(quadros_com_origem, ranking, percentual)
        destino = saida_base.parent / f"{saida_base.stem}_perda{percentual:02d}{saida_base.suffix}"
        resultado = escrever_pcap(destino, [quadro for _, quadro, _ in filtrados])
        resultados[percentual] = {"arquivo": destino.name, **resultado}
    saida_base.with_suffix(".json").write_text(
        json.dumps({"tipo_base": tipo_base, "niveis_perda": resultados, **verdade}, indent=1),
        encoding="utf-8")
    return {"niveis_perda": resultados, "n_sessoes": len(verdade["sessoes"])}


if __name__ == "__main__":
    tipo_arg, semente_arg, saida_arg = sys.argv[1:4]
    resultado = gerar(json.loads(tipo_arg), int(semente_arg), Path(saida_arg))
    print(json.dumps(resultado, default=str))
