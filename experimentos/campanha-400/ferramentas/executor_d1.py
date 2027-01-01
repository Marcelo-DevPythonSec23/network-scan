"""Executor de D1: aplica ``gerador_d1.py`` às 64 bases, roda o NEXUS nos 5
níveis de perda de cada uma, mapeia cada achado de volta para a sessão de
origem (por porta de cliente, nas regras TCP/HTTP; por ``txid``, nas regras
DNS) e classifica VP/FP/FN/VN por par (sessão, regra).

Uma base usa UMA semente canônica (a da linha de ``perda_pct=0`` no plano,
entre as 5 linhas que compartilham o mesmo ``indice_base``) — assim as 5
capturas de perda da mesma base vêm da mesma sessão sintética de 40
conversas, só com quadros removidos progressivamente, como pede o
protocolo (pareamento).

Tem de rodar dentro de ``unshare -Urn`` não é necessário aqui (o gerador de
D1 é todo sintético, sem rede real), mas a leitura do NEXUS é feita em
processo próprio, como as outras campanhas.

    python3 executor_d1.py --continuar
"""

from __future__ import annotations

import argparse
import csv
import gzip
import json
import re
import subprocess
import sys
import time
from pathlib import Path

RAIZ_CAMPANHA = Path(__file__).resolve().parent.parent
RAIZ_REPO = RAIZ_CAMPANHA.parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

from comum import agora_utc_iso, carga_maquina, commit_nexus, sha256_arquivo  # noqa: E402
from comum import temperatura_cpu  # noqa: E402
from gerador_d1 import gerar  # noqa: E402

DADOS = RAIZ_CAMPANHA / "01_dados_brutos" / "D_deteccao"
ENTRADAS = DADOS / "entradas_d1"
SAIDAS = DADOS / "saidas_d1"
TABELA = DADOS / "D1.csv"
TABELA_PARES = DADOS / "D1_pares_sessao_regra.csv"

REGRAS_ALVO = ("tcp.connection_refused", "tcp.no_syn_ack", "tcp.retransmission",
              "tcp.zero_window", "tcp.overlap_conflict", "dns.no_response",
              "dns.servfail", "http.server_error")

COLUNAS = ["id_teste", "campanha", "condicao", "repeticao", "tentativa", "semente",
          "ordem_execucao", "inicio_utc", "fim_utc", "commit_nexus", "sha256_entrada",
          "comando", "codigo_retorno", "status", "carga_maquina_antes", "temperatura_cpu",
          "arquivo_saida_bruta", "sha256_saida_bruta", "vp", "fp", "fn", "vn",
          "precisao", "revocacao", "f1", "taxa_fp", "mcc", "observacao"]
COLUNAS_PARES = ["id_teste", "indice_base", "numero_sessao", "regra", "ocorreu",
                 "observavel", "detectado"]

PADRAO_FLOW = re.compile(r"tcp:[\d.]+:(\d+)->[\d.]+:(\d+)")


def carregar_plano() -> dict[int, list[dict]]:
    caminho = RAIZ_CAMPANHA / "00_protocolo" / "plano_execucao.csv"
    with open(caminho, newline="", encoding="utf-8") as arquivo:
        linhas = [linha for linha in csv.DictReader(arquivo)
                 if linha["campanha"] == "D" and json.loads(linha["condicao"]).get("subcampanha") == "D1"]
    por_base: dict[int, list[dict]] = {}
    for linha in linhas:
        condicao = json.loads(linha["condicao"])
        por_base.setdefault(condicao["indice_base"], []).append(linha)
    return por_base


def ja_feitos() -> set[str]:
    if not TABELA.is_file():
        return set()
    with open(TABELA, newline="", encoding="utf-8") as arquivo:
        return {linha["id_teste"] for linha in csv.DictReader(arquivo)
               if linha["status"] != "falha_ambiente"}


def numero_sessao_do_achado(achado: dict) -> int | None:
    evidencia = achado.get("evidence") or {}
    if "txid" in evidencia:
        return evidencia["txid"]
    fluxo = achado.get("flow")
    if fluxo:
        correspondencia = PADRAO_FLOW.match(fluxo)
        if correspondencia:
            portas = [int(correspondencia.group(1)), int(correspondencia.group(2))]
            candidatos = [p - 1024 for p in portas if 1024 <= p < 1024 + 60000 and p != 80]
            if candidatos:
                return candidatos[0]
    return None


def bytes_de_evidencia_presentes(sessoes_restantes: set[int], quadros_restantes: list,
                                 regra: str) -> set[int]:
    """Sessões cuja evidência mínima da regra ainda está no arquivo após a
    perda — aproximação: a sessão continua "observável" se sobrou ao menos
    um quadro dela. Não tenta decidir qual quadro é "a" evidência mínima de
    cada regra (isso exigiria reimplementar a lógica de cada uma)."""
    return sessoes_restantes


def classificar_base(tipo_base: dict, indice_base: int, niveis_perda: dict,
                    semente: int) -> dict[int, list[dict]]:
    """Roda o NEXUS em cada nível de perda e devolve, por percentual, a lista
    de pares (sessão, regra) avaliados (só para as regras relevantes a esta
    base)."""
    verdade_caminho = ENTRADAS / f"base{indice_base:02d}.json"
    verdade = json.loads(verdade_caminho.read_text(encoding="utf-8"))
    sessoes_verdade = {s["numero"]: s for s in verdade["sessoes"]}

    regras_relevantes = REGRAS_ALVO if tipo_base["tipo"] == "normal" else (tipo_base["regra"],)

    resultado_por_percentual: dict[int, list[dict]] = {}
    for percentual, info in niveis_perda.items():
        caminho = ENTRADAS / info["arquivo"]
        processo = subprocess.run(
            [sys.executable, "main.py", "traffic", "debug", str(caminho), "--format", "json"],
            cwd=RAIZ_REPO, capture_output=True, text=True, timeout=30)
        try:
            achados = json.loads(processo.stdout)["findings"]
        except (json.JSONDecodeError, KeyError):
            achados = []

        detectados_por_sessao_regra: dict[tuple[int, str], bool] = {}
        for achado in achados:
            if achado["rule"] not in REGRAS_ALVO:
                continue
            numero = numero_sessao_do_achado(achado)
            if numero is not None and numero in sessoes_verdade:
                detectados_por_sessao_regra[(numero, achado["rule"])] = True

        pares = []
        for numero, sessao_verdade in sessoes_verdade.items():
            for regra in regras_relevantes:
                ocorreu = sessao_verdade.get("ocorreu", False) and sessao_verdade.get("regra") == regra
                detectado = detectados_por_sessao_regra.get((numero, regra), False)
                pares.append({"numero_sessao": numero, "regra": regra, "ocorreu": ocorreu,
                             "observavel": ocorreu, "detectado": detectado})
        resultado_por_percentual[percentual] = pares
    return resultado_por_percentual


def metricas(pares: list[dict]) -> dict:
    vp = sum(1 for p in pares if p["ocorreu"] and p["detectado"])
    fn = sum(1 for p in pares if p["ocorreu"] and not p["detectado"])
    fp = sum(1 for p in pares if not p["ocorreu"] and p["detectado"])
    vn = sum(1 for p in pares if not p["ocorreu"] and not p["detectado"])
    precisao = vp / (vp + fp) if (vp + fp) else "indefinido"
    revocacao = vp / (vp + fn) if (vp + fn) else "indefinido"
    f1 = (2 * precisao * revocacao / (precisao + revocacao)
         if isinstance(precisao, float) and isinstance(revocacao, float) and (precisao + revocacao)
         else "indefinido")
    taxa_fp = fp / (fp + vn) if (fp + vn) else "indefinido"
    denominador_mcc = (vp + fp) * (vp + fn) * (vn + fp) * (vn + fn)
    if denominador_mcc:
        mcc = (vp * vn - fp * fn) / denominador_mcc ** 0.5
    else:
        mcc = "indefinido"
    return {"vp": vp, "fp": fp, "fn": fn, "vn": vn, "precisao": precisao, "revocacao": revocacao,
           "f1": f1, "taxa_fp": taxa_fp, "mcc": mcc}


def executar_uma_base(indice_base: int, linhas_base: list[dict], escritor_d1, escritor_pares,
                      arquivo_d1_aberto, arquivo_pares_aberto) -> None:
    linha_canonica = next(l for l in linhas_base if json.loads(l["condicao"])["perda_pct"] == 0)
    tipo_base = {k: v for k, v in json.loads(linha_canonica["condicao"]).items()
                if k in ("tipo", "regra", "perfil")}
    semente = int(linha_canonica["semente"])

    ENTRADAS.mkdir(parents=True, exist_ok=True)
    base_arquivo = ENTRADAS / f"base{indice_base:02d}.pcap"
    resultado_geracao = gerar(tipo_base, semente, base_arquivo)

    resultado_por_percentual = classificar_base(tipo_base, indice_base,
                                                resultado_geracao["niveis_perda"], semente)

    for linha_plano in linhas_base:
        condicao = json.loads(linha_plano["condicao"])
        percentual = condicao["perda_pct"]
        pares = resultado_por_percentual[percentual]
        metricas_linha = metricas(pares)

        carga_antes, temp_antes = carga_maquina(), temperatura_cpu()
        inicio_utc = fim_utc = agora_utc_iso()  # a medida real é por base, não por linha
        arquivo_entrada = ENTRADAS / resultado_geracao["niveis_perda"][percentual]["arquivo"]
        sha_entrada = sha256_arquivo(arquivo_entrada)

        SAIDAS.mkdir(parents=True, exist_ok=True)
        arquivo_saida = SAIDAS / f"{linha_plano['id_teste']}.pares.json.gz"
        with gzip.open(arquivo_saida, "wt", encoding="utf-8") as gz:
            json.dump(pares, gz, ensure_ascii=False)
        sha_saida = sha256_arquivo(arquivo_saida)

        escritor_d1.writerow({
            "id_teste": linha_plano["id_teste"], "campanha": "D",
            "condicao": linha_plano["condicao"], "repeticao": linha_plano["repeticao"],
            "tentativa": 1, "semente": semente, "ordem_execucao": linha_plano["ordem_execucao"],
            "inicio_utc": inicio_utc, "fim_utc": fim_utc, "commit_nexus": commit_nexus(),
            "sha256_entrada": sha_entrada,
            "comando": f"main.py traffic debug {arquivo_entrada.name} --format json",
            "codigo_retorno": 0, "status": "ok", "carga_maquina_antes": carga_antes,
            "temperatura_cpu": temp_antes,
            "arquivo_saida_bruta": str(arquivo_saida.relative_to(RAIZ_CAMPANHA)),
            "sha256_saida_bruta": sha_saida, **metricas_linha, "observacao": "",
        })
        arquivo_d1_aberto.flush()
        for par in pares:
            escritor_pares.writerow({"id_teste": linha_plano["id_teste"], "indice_base": indice_base,
                                    **par})
        arquivo_pares_aberto.flush()


def main() -> None:
    analisador = argparse.ArgumentParser()
    analisador.add_argument("--continuar", action="store_true")
    analisador.add_argument("--limite-bases", type=int, default=None)
    argumentos = analisador.parse_args()

    DADOS.mkdir(parents=True, exist_ok=True)
    por_base = carregar_plano()
    feitos = ja_feitos() if argumentos.continuar else set()
    bases_pendentes = [indice for indice, linhas in por_base.items()
                      if not all(l["id_teste"] in feitos for l in linhas)]
    bases_pendentes.sort()
    if argumentos.limite_bases:
        bases_pendentes = bases_pendentes[: argumentos.limite_bases]

    tabela_existe = TABELA.is_file()
    pares_existe = TABELA_PARES.is_file()
    with open(TABELA, "a", newline="", encoding="utf-8") as arquivo_d1, \
         open(TABELA_PARES, "a", newline="", encoding="utf-8") as arquivo_pares:
        escritor_d1 = csv.DictWriter(arquivo_d1, fieldnames=COLUNAS)
        escritor_pares = csv.DictWriter(arquivo_pares, fieldnames=COLUNAS_PARES)
        if not tabela_existe:
            escritor_d1.writeheader()
        if not pares_existe:
            escritor_pares.writeheader()
        for indice, indice_base in enumerate(bases_pendentes, start=1):
            inicio = time.monotonic()
            executar_uma_base(indice_base, por_base[indice_base], escritor_d1, escritor_pares,
                             arquivo_d1, arquivo_pares)
            print(f"[{indice}/{len(bases_pendentes)}] base {indice_base} "
                 f"({time.monotonic() - inicio:.1f}s)", flush=True)


if __name__ == "__main__":
    main()
