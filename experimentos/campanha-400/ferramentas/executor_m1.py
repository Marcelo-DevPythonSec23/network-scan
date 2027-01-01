"""Executor da subcampanha M1 (leitura de arquivo): gera a entrada, roda o
NEXUS em processo novo, amostra RSS de fora do processo, grava o resultado.

    python3 executor_m1.py --continuar

Idempotente: pula id_teste já presente em M.csv (status != falha_ambiente).
Grava cada teste assim que termina (não só no final do lote).
"""

from __future__ import annotations

import argparse
import csv
import gzip
import json
import subprocess
import sys
import time
from pathlib import Path

RAIZ_CAMPANHA = Path(__file__).resolve().parent.parent
RAIZ_REPO = RAIZ_CAMPANHA.parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

from amostrador_rss import AmostradorRSS, inclinacao_terco_final  # noqa: E402
from comum import COLUNAS_M, COLUNAS_RSS  # noqa: E402
from comum import agora_utc_iso, carga_maquina, commit_nexus, sha256_arquivo  # noqa: E402
from comum import temperatura_cpu  # noqa: E402
from gerador_m1 import gerar  # noqa: E402

DADOS = RAIZ_CAMPANHA / "01_dados_brutos" / "M_memoria"
ENTRADAS = DADOS / "entradas"
SAIDAS = DADOS / "saidas"
TABELA = DADOS / "M.csv"
TABELA_RSS = DADOS / "M_serie_rss.csv"
COLUNAS = COLUNAS_M


def ja_feitos() -> set[str]:
    if not TABELA.is_file():
        return set()
    with open(TABELA, newline="", encoding="utf-8") as arquivo:
        return {linha["id_teste"] for linha in csv.DictReader(arquivo)
               if linha["status"] != "falha_ambiente"}


def carregar_plano() -> list[dict]:
    caminho = RAIZ_CAMPANHA / "00_protocolo" / "plano_execucao.csv"
    with open(caminho, newline="", encoding="utf-8") as arquivo:
        linhas = [linha for linha in csv.DictReader(arquivo)
                 if linha["campanha"] == "M" and json.loads(linha["condicao"]).get("subcampanha") == "M1"]
    linhas.sort(key=lambda linha: int(linha["ordem_execucao"]))
    return linhas


def montar_comando(modo: str, entrada: Path) -> list[str]:
    if modo == "traffic_debug":
        return [sys.executable, "main.py", "traffic", "debug", str(entrada), "--format", "json"]
    if modo == "traffic_monitor_read":
        return [sys.executable, "main.py", "traffic", "monitor", "--read", str(entrada),
               "--statistics-interval", "0"]
    raise ValueError(f"modo desconhecido: {modo}")


def extrair_metricas(modo: str, saida_stdout: bytes, pacotes: int) -> dict:
    """Campos usados no teto (evicted_flows etc.) só existem no modo monitor."""
    if modo != "traffic_monitor_read":
        return {"buffered_stream_bytes": "", "evicted_flows": ""}
    try:
        ultima_linha = [l for l in saida_stdout.decode().splitlines() if l.strip()][-1]
        evento = json.loads(ultima_linha)
        stats = evento.get("statistics", evento)
        return {"buffered_stream_bytes": stats.get("buffered_stream_bytes", ""),
               "evicted_flows": stats.get("evicted_flows", "")}
    except (IndexError, json.JSONDecodeError, KeyError):
        return {"buffered_stream_bytes": "", "evicted_flows": ""}


def executar_um(linha_plano: dict, tentativa: int, escritor_m, escritor_rss,
                arquivo_m_aberto, arquivo_rss_aberto) -> None:
    id_teste = linha_plano["id_teste"]
    condicao = json.loads(linha_plano["condicao"])
    cenario, tamanho, modo = condicao["cenario"], condicao["tamanho"], condicao["modo"]
    semente = int(linha_plano["semente"])

    entrada = ENTRADAS / f"{id_teste}.pcap"
    if not entrada.is_file():
        gerar(cenario, tamanho, semente, entrada)
    sha_entrada = sha256_arquivo(entrada)

    comando = montar_comando(modo, entrada)
    carga_antes = carga_maquina()
    temp_antes = temperatura_cpu()
    inicio = agora_utc_iso()

    processo = subprocess.Popen(comando, cwd=RAIZ_REPO, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE)
    amostrador = AmostradorRSS(processo.pid, intervalo_s=0.5)
    amostrador.iniciar()
    status, codigo_retorno, observacao = "ok", None, ""
    try:
        stdout, stderr = processo.communicate(timeout=180)
        codigo_retorno = processo.returncode
        if codigo_retorno != 0:
            status = "falha_nexus"
    except subprocess.TimeoutExpired:
        processo.kill()
        stdout, stderr = processo.communicate()
        status, codigo_retorno, observacao = "tempo_esgotado", None, "killed após 180s"
    fim = agora_utc_iso()
    resumo_rss = amostrador.parar()

    SAIDAS.mkdir(parents=True, exist_ok=True)
    arquivo_saida = SAIDAS / f"{id_teste}.stdout.json.gz"
    with gzip.open(arquivo_saida, "wb") as gz:
        gz.write(stdout)
    (SAIDAS / f"{id_teste}.stderr.txt").write_bytes(stderr)
    sha_saida = sha256_arquivo(arquivo_saida)

    pico = resumo_rss["rss_pico_bytes"]
    mib_mil_pacotes = (pico / (1024 * 1024)) / (tamanho / 1000) if pico and tamanho else ""
    inclinacao = inclinacao_terco_final(resumo_rss["serie_s_bytes"])
    extras = extrair_metricas(modo, stdout, tamanho)

    escritor_m.writerow({
        "id_teste": id_teste, "campanha": "M", "condicao": linha_plano["condicao"],
        "repeticao": linha_plano["repeticao"], "tentativa": tentativa, "semente": semente,
        "ordem_execucao": linha_plano["ordem_execucao"], "inicio_utc": inicio, "fim_utc": fim,
        "commit_nexus": commit_nexus(), "sha256_entrada": sha_entrada,
        "comando": " ".join(comando), "codigo_retorno": codigo_retorno if codigo_retorno is not None else "",
        "status": status, "carga_maquina_antes": carga_antes, "temperatura_cpu": temp_antes,
        "arquivo_saida_bruta": str(arquivo_saida.relative_to(RAIZ_CAMPANHA)),
        "sha256_saida_bruta": sha_saida,
        "rss_inicial_bytes": resumo_rss["rss_inicial_bytes"] or "",
        "rss_pico_bytes": pico or "", "rss_final_bytes": resumo_rss["rss_final_bytes"] or "",
        "mib_por_mil_pacotes": mib_mil_pacotes, "mib_por_mil_fluxos": "",
        "inclinacao_terco_final_bytes_s": inclinacao if inclinacao is not None else "",
        **extras, "observacao": observacao,
    })
    arquivo_m_aberto.flush()
    for t_s, rss in resumo_rss["serie_s_bytes"]:
        escritor_rss.writerow({"id_teste": id_teste, "t_s": f"{t_s:.3f}", "rss_bytes": rss})
    arquivo_rss_aberto.flush()


def main() -> None:
    global DADOS, ENTRADAS, SAIDAS, TABELA, TABELA_RSS
    analisador = argparse.ArgumentParser()
    analisador.add_argument("--continuar", action="store_true")
    analisador.add_argument("--limite", type=int, default=None,
                           help="roda só N testes (piloto/depuração)")
    analisador.add_argument("--piloto", action="store_true",
                           help="grava em 01_dados_brutos/extras/piloto_m/ em vez do "
                                "M.csv oficial (CLAUDE.md Fase 2: piloto de 5% fica em extras/)")
    argumentos = analisador.parse_args()

    if argumentos.piloto:
        DADOS = RAIZ_CAMPANHA / "01_dados_brutos" / "extras" / "piloto_m"
        ENTRADAS = DADOS / "entradas"
        SAIDAS = DADOS / "saidas"
        TABELA = DADOS / "M.csv"
        TABELA_RSS = DADOS / "M_serie_rss.csv"

    DADOS.mkdir(parents=True, exist_ok=True)
    feitos = ja_feitos() if argumentos.continuar else set()
    plano = carregar_plano()
    pendentes = [linha for linha in plano if linha["id_teste"] not in feitos]
    if argumentos.limite:
        pendentes = pendentes[: argumentos.limite]

    tabela_existe = TABELA.is_file()
    rss_existe = TABELA_RSS.is_file()
    with open(TABELA, "a", newline="", encoding="utf-8") as arquivo_m, \
         open(TABELA_RSS, "a", newline="", encoding="utf-8") as arquivo_rss:
        escritor_m = csv.DictWriter(arquivo_m, fieldnames=COLUNAS)
        escritor_rss = csv.DictWriter(arquivo_rss, fieldnames=COLUNAS_RSS)
        if not tabela_existe:
            escritor_m.writeheader()
        if not rss_existe:
            escritor_rss.writeheader()
        for indice, linha_plano in enumerate(pendentes, start=1):
            inicio = time.monotonic()
            executar_um(linha_plano, tentativa=1, escritor_m=escritor_m,
                       escritor_rss=escritor_rss, arquivo_m_aberto=arquivo_m,
                       arquivo_rss_aberto=arquivo_rss)
            print(f"[{indice}/{len(pendentes)}] {linha_plano['id_teste']} "
                 f"({time.monotonic() - inicio:.1f}s)", flush=True)


if __name__ == "__main__":
    main()
