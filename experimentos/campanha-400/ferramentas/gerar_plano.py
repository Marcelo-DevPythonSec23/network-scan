"""Gera 00_protocolo/plano_execucao.csv: as 1.600 linhas da campanha, com
sementes derivadas de SEMENTE_MESTRA e ordem de execução sorteada dentro de
cada campanha (para que aquecimento de máquina não vire efeito espúrio).

Determinístico: rodar de novo com a mesma SEMENTE_MESTRA gera o arquivo
byte-a-byte idêntico.

    python3 experimentos/campanha-400/ferramentas/gerar_plano.py
"""

from __future__ import annotations

import csv
import json
import random
from pathlib import Path

SEMENTE_MESTRA = 20270101
RAIZ = Path(__file__).resolve().parent.parent
SAIDA = RAIZ / "00_protocolo" / "plano_execucao.csv"


def semente_do_teste(id_teste: str) -> int:
    """Semente de 32 bits derivada de SEMENTE_MESTRA e do ID — reprodutível e
    independente da ordem em que os testes são gerados ou executados."""
    rng = random.Random(f"{SEMENTE_MESTRA}:{id_teste}")
    return rng.getrandbits(32)


def linhas_m() -> list[dict]:
    linhas = []
    numero = 1
    # M1: 240 = 4 cenarios x 3 tamanhos x 2 modos x 10 repeticoes
    cenarios = ("um_fluxo", "pacotes_pequenos", "muitos_fluxos", "degradado")
    tamanhos = (10_000, 50_000, 200_000)
    modos = ("traffic_debug", "traffic_monitor_read")
    for cenario in cenarios:
        for tamanho in tamanhos:
            for modo in modos:
                for repeticao in range(1, 11):
                    id_teste = f"M-{numero:03d}"
                    condicao = json.dumps({"subcampanha": "M1", "cenario": cenario,
                                          "tamanho": tamanho, "modo": modo})
                    linhas.append({"id_teste": id_teste, "campanha": "M", "condicao": condicao,
                                  "repeticao": repeticao, "semente": semente_do_teste(id_teste)})
                    numero += 1
    # M2: 160 = 4 taxas x 4 cenarios x 10 repeticoes
    taxas = (2_000, 5_000, 10_000, 20_000)
    for taxa in taxas:
        for cenario in cenarios:
            for repeticao in range(1, 11):
                id_teste = f"M-{numero:03d}"
                condicao = json.dumps({"subcampanha": "M2", "taxa_pps": taxa, "cenario": cenario,
                                      "duracao_s": 60})
                linhas.append({"id_teste": id_teste, "campanha": "M", "condicao": condicao,
                              "repeticao": repeticao, "semente": semente_do_teste(id_teste)})
                numero += 1
    assert numero - 1 == 400, numero
    return linhas


def linhas_v() -> list[dict]:
    linhas = []
    numero = 1
    taxas = (2_000, 5_000, 8_000, 10_000, 12_500, 15_000, 20_000, 40_000)
    perfis = ("udp", "tcp_http")
    for taxa in taxas:
        for perfil in perfis:
            for repeticao in range(1, 26):
                id_teste = f"V-{numero:03d}"
                condicao = json.dumps({"taxa_pps": taxa, "perfil": perfil, "duracao_s": 10})
                linhas.append({"id_teste": id_teste, "campanha": "V", "condicao": condicao,
                              "repeticao": repeticao, "semente": semente_do_teste(id_teste)})
                numero += 1
    assert numero - 1 == 400, numero
    return linhas


def linhas_c() -> list[dict]:
    linhas = []
    numero = 1
    familias = tuple(f"C{n:02d}" for n in range(1, 11))
    for familia in familias:
        for indice in range(1, 41):
            id_teste = f"C-{numero:03d}"
            condicao = json.dumps({"familia": familia, "indice_captura": indice})
            linhas.append({"id_teste": id_teste, "campanha": "C", "condicao": condicao,
                          "repeticao": 1, "semente": semente_do_teste(id_teste)})
            numero += 1
    assert numero - 1 == 400, numero
    return linhas


def linhas_d() -> list[dict]:
    linhas = []
    numero = 1
    # D1: 320 = 64 capturas-base x 5 niveis de perda
    regras = ("tcp.connection_refused", "tcp.no_syn_ack", "tcp.retransmission",
             "tcp.zero_window", "tcp.overlap_conflict", "dns.no_response",
             "dns.servfail", "http.server_error")
    perfis_normais = ("keep_alive", "meio_fechamento_legitimo", "cliente_lento", "rajada",
                     "reordenacao_leve", "handshake_lento", "dns_repetido_legitimo",
                     "conexao_curta")
    bases = []
    for regra in regras:
        for replica in range(1, 5):
            bases.append({"tipo": "anomalia", "regra": regra, "replica": replica})
    for perfil in perfis_normais:
        for replica in range(1, 5):
            bases.append({"tipo": "normal", "perfil": perfil, "replica": replica})
    assert len(bases) == 64, len(bases)
    niveis_perda = (0, 1, 5, 10, 20)
    for indice_base, base in enumerate(bases, start=1):
        for nivel in niveis_perda:
            id_teste = f"D-{numero:03d}"
            condicao = json.dumps({"subcampanha": "D1", "indice_base": indice_base,
                                  **base, "perda_pct": nivel})
            linhas.append({"id_teste": id_teste, "campanha": "D", "condicao": condicao,
                          "repeticao": 1, "semente": semente_do_teste(id_teste)})
            numero += 1
    assert numero - 1 == 320, numero
    # D2: 80 = 40 SSH + 40 TLS
    for indice in range(1, 21):
        id_teste = f"D-{numero:03d}"
        condicao = json.dumps({"subcampanha": "D2", "servico": "ssh", "classe": "antiga",
                              "indice": indice})
        linhas.append({"id_teste": id_teste, "campanha": "D", "condicao": condicao,
                      "repeticao": 1, "semente": semente_do_teste(id_teste)})
        numero += 1
    for indice in range(1, 21):
        id_teste = f"D-{numero:03d}"
        condicao = json.dumps({"subcampanha": "D2", "servico": "ssh", "classe": "atual",
                              "indice": indice})
        linhas.append({"id_teste": id_teste, "campanha": "D", "condicao": condicao,
                      "repeticao": 1, "semente": semente_do_teste(id_teste)})
        numero += 1
    for indice in range(1, 21):
        id_teste = f"D-{numero:03d}"
        condicao = json.dumps({"subcampanha": "D2", "servico": "tls", "classe": "obsoleta",
                              "indice": indice})
        linhas.append({"id_teste": id_teste, "campanha": "D", "condicao": condicao,
                      "repeticao": 1, "semente": semente_do_teste(id_teste)})
        numero += 1
    for indice in range(1, 21):
        id_teste = f"D-{numero:03d}"
        condicao = json.dumps({"subcampanha": "D2", "servico": "tls", "classe": "atual",
                              "indice": indice})
        linhas.append({"id_teste": id_teste, "campanha": "D", "condicao": condicao,
                      "repeticao": 1, "semente": semente_do_teste(id_teste)})
        numero += 1
    assert numero - 1 == 400, numero
    return linhas


def ordem_sorteada(linhas: list[dict], campanha: str) -> None:
    """Embaralha a ordem de execução dentro de uma campanha, determinística
    por campanha (semente derivada de SEMENTE_MESTRA + nome da campanha)."""
    rng = random.Random(f"{SEMENTE_MESTRA}:ordem:{campanha}")
    indices = list(range(len(linhas)))
    rng.shuffle(indices)
    for posicao, indice in enumerate(indices):
        linhas[indice]["ordem_execucao"] = posicao + 1


def main() -> None:
    por_campanha = {"M": linhas_m(), "V": linhas_v(), "C": linhas_c(), "D": linhas_d()}
    for campanha, linhas in por_campanha.items():
        ordem_sorteada(linhas, campanha)
    todas = [linha for linhas in por_campanha.values() for linha in linhas]
    assert len(todas) == 1600, len(todas)
    assert len({linha["id_teste"] for linha in todas}) == 1600, "IDs duplicados"
    todas.sort(key=lambda linha: linha["id_teste"])
    SAIDA.parent.mkdir(parents=True, exist_ok=True)
    with open(SAIDA, "w", newline="", encoding="utf-8") as arquivo:
        campos = ["id_teste", "campanha", "condicao", "repeticao", "semente", "ordem_execucao"]
        escritor = csv.DictWriter(arquivo, fieldnames=campos)
        escritor.writeheader()
        escritor.writerows(todas)
    print(f"{len(todas)} linhas escritas em {SAIDA}")


if __name__ == "__main__":
    main()
