"""Executor da campanha C (confiabilidade): gera cada captura da família
indicada, roda o comparador (NEXUS x TShark x verdade do gerador,
``comparador_c.py``), confere determinismo (roda o comando principal duas
vezes) e grava ``C.csv`` (uma linha por teste) + ``C_campos.csv`` (uma linha
por divergência encontrada).

C01-C06 precisam de rede real (TCP/DNS/HTTP/TLS de verdade), então os
geradores correspondentes rodam em subprocesso dentro de
``unshare -Urn`` — mas o restante deste executor (leitura com NEXUS,
comparação com TShark) roda no processo normal, sem precisar de namespace,
porque só lê o arquivo pcap já gravado.

C07-C10 são sintéticos (sem rede), então rodam em processo, sem
``unshare``.

    python3 executor_c.py --continuar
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

from comum import agora_utc_iso, carga_maquina, commit_nexus, sha256_arquivo  # noqa: E402
from comum import temperatura_cpu  # noqa: E402
import comparador_c as comparador  # noqa: E402

DADOS = RAIZ_CAMPANHA / "01_dados_brutos" / "C_confiabilidade"
ENTRADAS = DADOS / "entradas_c"
SAIDAS = DADOS / "saidas_c"
TABELA = DADOS / "C.csv"
TABELA_CAMPOS = DADOS / "C_campos.csv"
MAPA_CAMPOS = Path(__file__).resolve().parent / "mapa_campos_c.json"

FAMILIAS_REDE = {"C01", "C02", "C03", "C04", "C05", "C06"}
FAMILIAS_SINTETICAS = {"C07", "C08", "C09", "C10"}

COLUNAS = ["id_teste", "campanha", "condicao", "repeticao", "tentativa", "semente",
          "ordem_execucao", "inicio_utc", "fim_utc", "commit_nexus", "sha256_entrada",
          "comando", "codigo_retorno", "status", "carga_maquina_antes", "temperatura_cpu",
          "arquivo_saida_bruta", "sha256_saida_bruta", "familia",
          "pacotes_nexus", "pacotes_tshark", "campos_comparados", "campos_concordantes",
          "integridade_sha256_ok", "integridade_sha256_total", "determinismo_ok",
          "excecao_nexus", "kernel_tp_drops", "observacao"]
COLUNAS_CAMPOS = ["id_teste", "familia", "pacote", "campo", "valor_tshark", "valor_nexus",
                  "valor_verdade", "causa", "detalhe"]


def carregar_plano() -> list[dict]:
    linhas = []
    with open(RAIZ_CAMPANHA / "00_protocolo" / "plano_execucao.csv", newline="", encoding="utf-8") as arquivo:
        for linha in csv.DictReader(arquivo):
            if linha["campanha"] == "C":
                linha["condicao_dict"] = json.loads(linha["condicao"])
                linhas.append(linha)
    linhas.sort(key=lambda linha: int(linha["ordem_execucao"]))
    return linhas


def ja_feitos() -> set[str]:
    if not TABELA.is_file():
        return set()
    with open(TABELA, newline="", encoding="utf-8") as arquivo:
        return {linha["id_teste"] for linha in csv.DictReader(arquivo) if linha["status"] != "falha_ambiente"}


def gerar_captura(familia: str, semente: int, destino: Path) -> dict:
    """Devolve a 'verdade' (dict ou list, conforme a família) lida do
    ``.json`` de lado que cada gerador grava."""
    if familia in ("C01", "C02", "C03"):
        comando = ["unshare", "-Urn", sys.executable, "gerador_c_tcp.py", familia, str(semente), str(destino)]
    elif familia in ("C04", "C05", "C06"):
        comando = ["unshare", "-Urn", sys.executable, "gerador_c_app.py", familia, str(semente), str(destino)]
    else:
        comando = [sys.executable, "gerador_c_estrutural.py", familia, str(semente), str(destino)]
    resultado = subprocess.run(comando, cwd=Path(__file__).resolve().parent, capture_output=True,
                               text=True, timeout=90)
    if resultado.returncode != 0:
        raise RuntimeError(f"gerador falhou (código {resultado.returncode}): {resultado.stderr[-2000:]}")
    verdade_arquivo = destino.with_suffix(destino.suffix + ".json")
    return json.loads(verdade_arquivo.read_text())


def atualizar_mapa_campos(familia: str, itens_de_referencia: list[dict]) -> None:
    """Mantém ``mapa_campos_c.json`` — a lista de campos efetivamente
    comparados por família — sempre atualizada (fonte de verdade real, não
    só a intenção descrita no PROTOCOLO.md)."""
    mapa = json.loads(MAPA_CAMPOS.read_text()) if MAPA_CAMPOS.is_file() else {}
    campos = sorted({item["campo"].split("[")[0].split("=")[0].split(".porta")[0]
                    for item in itens_de_referencia} | set(mapa.get(familia, [])))
    mapa[familia] = campos
    MAPA_CAMPOS.write_text(json.dumps(mapa, indent=1, sort_keys=True, ensure_ascii=False), encoding="utf-8")


def executar_um(linha: dict, ordem: int, total: int, escritor_c, escritor_campos, arquivo_c) -> None:
    id_teste = linha["id_teste"]
    familia = linha["condicao_dict"]["familia"]
    semente = int(linha["semente"])
    repeticao = int(linha["repeticao"])

    ENTRADAS.mkdir(parents=True, exist_ok=True)
    SAIDAS.mkdir(parents=True, exist_ok=True)
    entrada = ENTRADAS / f"{id_teste}.pcap"

    carga_antes, temp_antes = carga_maquina(), temperatura_cpu()
    inicio_utc = agora_utc_iso()
    status, observacao = "ok", ""
    resumo: dict = {}
    itens: list[dict] = []
    determinismo_ok = None
    kernel_tp_drops = None

    try:
        verdade = gerar_captura(familia, semente, entrada)
        kernel_tp_drops = verdade.get("kernel_tp_drops") if isinstance(verdade, dict) else None
        resumo, itens = comparador.COMPARADORES[familia](entrada, verdade)
        determinismo_ok = comparador.verificar_determinismo(entrada, familia)
    except subprocess.TimeoutExpired:
        status, observacao = "tempo_esgotado", "gerador ou comparador excedeu o tempo limite"
    except Exception as exc:  # noqa: BLE001 — falha é dado, precisa ficar registrada
        status, observacao = "falha_nexus", f"{type(exc).__name__}: {exc}"

    fim_utc = agora_utc_iso()
    sha_entrada = sha256_arquivo(entrada) if entrada.is_file() else ""

    saida_bruta = SAIDAS / f"{id_teste}.json.gz"
    with gzip.open(saida_bruta, "wt", encoding="utf-8") as arquivo_saida:
        json.dump({"resumo": resumo, "itens": itens}, arquivo_saida, ensure_ascii=False)
    sha_saida = sha256_arquivo(saida_bruta)

    escritor_c.writerow({
        "id_teste": id_teste, "campanha": "C", "condicao": linha["condicao"],
        "repeticao": repeticao, "tentativa": 1, "semente": semente,
        "ordem_execucao": linha["ordem_execucao"], "inicio_utc": inicio_utc, "fim_utc": fim_utc,
        "commit_nexus": commit_nexus(), "sha256_entrada": sha_entrada,
        "comando": f"gerador_c_*.py {familia} {semente}", "codigo_retorno": "", "status": status,
        "carga_maquina_antes": carga_antes, "temperatura_cpu": temp_antes,
        "arquivo_saida_bruta": str(saida_bruta.relative_to(RAIZ_CAMPANHA)), "sha256_saida_bruta": sha_saida,
        "familia": familia,
        "pacotes_nexus": resumo.get("pacotes_nexus", ""), "pacotes_tshark": resumo.get("pacotes_tshark", ""),
        "campos_comparados": resumo.get("campos_comparados", ""),
        "campos_concordantes": resumo.get("campos_concordantes", ""),
        "integridade_sha256_ok": resumo.get("integridade_sha256_ok", ""),
        "integridade_sha256_total": resumo.get("integridade_sha256_total", ""),
        "determinismo_ok": determinismo_ok if determinismo_ok is not None else "",
        "excecao_nexus": resumo.get("excecao_nexus", ""), "kernel_tp_drops": kernel_tp_drops,
        "observacao": observacao,
    })
    arquivo_c.flush()

    for item in itens:
        escritor_campos.writerow({
            "id_teste": id_teste, "familia": familia, "pacote": item.get("pacote", ""),
            "campo": item.get("campo", ""),
            "valor_tshark": json.dumps(item.get("valor_tshark"), ensure_ascii=False),
            "valor_nexus": json.dumps(item.get("valor_nexus"), ensure_ascii=False),
            "valor_verdade": json.dumps(item.get("valor_verdade"), ensure_ascii=False),
            "causa": item.get("causa", ""), "detalhe": item.get("detalhe", ""),
        })

    if itens:
        atualizar_mapa_campos(familia, itens)

    # Entrada fica no disco local (não é commitada — .gitignore cobre
    # entradas_c/*.pcap; só semente + comando + SHA-256 vão para o git,
    # como nas outras campanhas), para poder reanalisar sem regerar.

    print(f"[{ordem}/{total}] {id_teste} familia={familia} status={status} "
         f"campos={resumo.get('campos_concordantes', '?')}/{resumo.get('campos_comparados', '?')} "
         f"determinismo={determinismo_ok}", flush=True)


def main() -> None:
    analisador = argparse.ArgumentParser()
    analisador.add_argument("--continuar", action="store_true")
    analisador.add_argument("--limite", type=int, default=None)
    analisador.add_argument("--familia", type=str, default=None)
    argumentos = analisador.parse_args()

    DADOS.mkdir(parents=True, exist_ok=True)
    feitos = ja_feitos() if argumentos.continuar else set()
    todas = carregar_plano()
    if argumentos.familia:
        todas = [linha for linha in todas if linha["condicao_dict"]["familia"] == argumentos.familia]
    pendentes = [linha for linha in todas if linha["id_teste"] not in feitos]
    if argumentos.limite:
        pendentes = pendentes[: argumentos.limite]

    tabela_existe = TABELA.is_file()
    tabela_campos_existe = TABELA_CAMPOS.is_file()
    with open(TABELA, "a", newline="", encoding="utf-8") as arquivo_c, \
         open(TABELA_CAMPOS, "a", newline="", encoding="utf-8") as arquivo_campos:
        escritor_c = csv.DictWriter(arquivo_c, fieldnames=COLUNAS)
        escritor_campos = csv.DictWriter(arquivo_campos, fieldnames=COLUNAS_CAMPOS)
        if not tabela_existe:
            escritor_c.writeheader()
        if not tabela_campos_existe:
            escritor_campos.writeheader()
        for indice, linha in enumerate(pendentes, start=1):
            executar_um(linha, indice, len(pendentes), escritor_c, escritor_campos, arquivo_c)


if __name__ == "__main__":
    main()
