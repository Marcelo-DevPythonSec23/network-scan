"""Executor da subcampanha M2 (captura ao vivo): par veth, emissor em
processo e núcleo separados, monitor em outro núcleo, RSS amostrado de
fora do processo do monitor.

Tem de rodar dentro de ``unshare -Urn`` (cria o namespace de rede; o par
veth é montado uma vez e reaproveitado por todos os testes do lote):

    unshare -Urn python3 executor_m2.py --continuar

Escreve na MESMA tabela de M1 (``01_dados_brutos/M_memoria/M.csv`` —
M1 e M2 são subcampanhas de M, seção 5.1 do PROTOCOLO.md), deixando em
branco as colunas que não produz.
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
from comum import agora_utc_iso, carga_maquina, commit_nexus, sha256_texto  # noqa: E402
from comum import temperatura_cpu  # noqa: E402
from rede_isolada import montar_par_veth  # noqa: E402

DADOS = RAIZ_CAMPANHA / "01_dados_brutos" / "M_memoria"
SAIDAS = DADOS / "saidas"
TABELA = DADOS / "M.csv"
TABELA_RSS = DADOS / "M_serie_rss.csv"
COLUNAS = COLUNAS_M

NUCLEO_MONITOR = "0"
NUCLEO_EMISSOR = "1"
INTERFACE_MONITOR = "veth1"
INTERFACE_EMISSOR = "veth0"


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
                 if linha["campanha"] == "M" and json.loads(linha["condicao"]).get("subcampanha") == "M2"]
    linhas.sort(key=lambda linha: int(linha["ordem_execucao"]))
    return linhas


def esperar_evento_start(processo: subprocess.Popen, tempo_limite: float = 5.0) -> bool:
    inicio = time.monotonic()
    while time.monotonic() - inicio < tempo_limite:
        linha = processo.stdout.readline()
        if not linha:
            return False
        try:
            evento = json.loads(linha)
        except json.JSONDecodeError:
            continue
        if evento.get("event") == "start":
            return True
    return False


def executar_um(linha_plano: dict, tentativa: int, escritor_m, escritor_rss,
                arquivo_m_aberto, arquivo_rss_aberto) -> None:
    id_teste = linha_plano["id_teste"]
    condicao = json.loads(linha_plano["condicao"])
    taxa, cenario, duracao = condicao["taxa_pps"], condicao["cenario"], condicao["duracao_s"]
    semente = int(linha_plano["semente"])

    carga_antes = carga_maquina()
    temp_antes = temperatura_cpu()
    inicio_utc = agora_utc_iso()
    status, observacao = "ok", ""
    resumo_emissor: dict = {}
    resumo_rss: dict = {}

    # DESVIO (ver DIARIO.md): a margem entre duracao e os parametros abaixo
    # tem de ser maior que o atraso de lançar o processo do emissor (medido
    # em ~0.3s, mas tratado com folga), senão o instantâneo de estatísticas
    # é tirado antes do emissor terminar e sobra uma perda que não é real —
    # é artefato do script, não do NEXUS.
    comando_monitor = ["taskset", "-c", NUCLEO_MONITOR, sys.executable, "main.py", "traffic",
                       "monitor", "--interface", INTERFACE_MONITOR, "--duration",
                       str(duracao + 8), "--statistics-interval", str(duracao + 5)]
    monitor = subprocess.Popen(comando_monitor, cwd=RAIZ_REPO, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, text=True)
    if not esperar_evento_start(monitor):
        monitor.kill()
        status, observacao = "falha_ambiente", "monitor não emitiu evento start a tempo"
        linhas_restantes = []
    else:
        amostrador = AmostradorRSS(monitor.pid, intervalo_s=0.5)
        amostrador.iniciar()
        comando_emissor = ["taskset", "-c", NUCLEO_EMISSOR, sys.executable, "emissor_live.py",
                           INTERFACE_EMISSOR, cenario, str(taxa), str(duracao), str(semente)]
        try:
            resultado_emissor = subprocess.run(comando_emissor, cwd=Path(__file__).resolve().parent,
                                               capture_output=True, text=True, timeout=duracao + 30,
                                               check=True)
            resumo_emissor = json.loads(resultado_emissor.stdout.strip().splitlines()[-1])
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, json.JSONDecodeError,
               IndexError) as exc:
            status, observacao = "falha_ambiente", f"emissor falhou: {exc}"
            resumo_emissor = {}
        try:
            saida_monitor, erro_monitor = monitor.communicate(timeout=duracao + 15)
        except subprocess.TimeoutExpired:
            monitor.kill()
            saida_monitor, erro_monitor = monitor.communicate()
            if status == "ok":
                status, observacao = "tempo_esgotado", "monitor não terminou a tempo"
        resumo_rss = amostrador.parar()
        linhas_restantes = [l for l in saida_monitor.splitlines() if l.strip()]

    fim_utc = agora_utc_iso()
    eventos_estatisticas = []
    for linha in linhas_restantes:
        try:
            evento = json.loads(linha)
        except json.JSONDecodeError:
            continue
        if evento.get("event") == "statistics":
            eventos_estatisticas.append(evento)
    ultima = eventos_estatisticas[-1] if eventos_estatisticas else {}

    SAIDAS.mkdir(parents=True, exist_ok=True)
    arquivo_saida = SAIDAS / f"{id_teste}.stdout.json.gz"
    conteudo_saida = json.dumps({"emissor": resumo_emissor,
                                 "monitor_eventos": eventos_estatisticas}, ensure_ascii=False)
    with gzip.open(arquivo_saida, "wt", encoding="utf-8") as gz:
        gz.write(conteudo_saida)
    sha_saida = sha256_texto(conteudo_saida)

    pico = resumo_rss.get("rss_pico_bytes")
    inclinacao = inclinacao_terco_final(resumo_rss["serie_s_bytes"]) if resumo_rss.get(
        "serie_s_bytes") else None
    captured = ultima.get("captured_packets")
    mib_mil_pacotes = (pico / (1024 * 1024)) / (captured / 1000) if pico and captured else ""

    escritor_m.writerow({
        "id_teste": id_teste, "campanha": "M", "condicao": linha_plano["condicao"],
        "repeticao": linha_plano["repeticao"], "tentativa": tentativa, "semente": semente,
        "ordem_execucao": linha_plano["ordem_execucao"], "inicio_utc": inicio_utc,
        "fim_utc": fim_utc, "commit_nexus": commit_nexus(), "sha256_entrada": "",
        "comando": " ".join(comando_monitor) + " && " + " ".join(
            ["emissor_live.py", INTERFACE_EMISSOR, cenario, str(taxa), str(duracao), str(semente)]),
        "codigo_retorno": monitor.returncode if monitor.returncode is not None else "",
        "status": status, "carga_maquina_antes": carga_antes, "temperatura_cpu": temp_antes,
        "arquivo_saida_bruta": str(arquivo_saida.relative_to(RAIZ_CAMPANHA)),
        "sha256_saida_bruta": sha_saida,
        "rss_inicial_bytes": resumo_rss.get("rss_inicial_bytes") or "",
        "rss_pico_bytes": pico or "",
        "rss_final_bytes": resumo_rss.get("rss_final_bytes") or "",
        "mib_por_mil_pacotes": mib_mil_pacotes, "mib_por_mil_fluxos": "",
        "inclinacao_terco_final_bytes_s": inclinacao if inclinacao is not None else "",
        "buffered_stream_bytes": ultima.get("buffered_stream_bytes", ""),
        "evicted_flows": ultima.get("evicted_flows", ""),
        "taxa_alvo_pps": taxa,
        "taxa_real_pps": resumo_emissor.get("taxa_real_pps", ""),
        "taxa_nao_atingida": resumo_emissor.get("alvo_nao_atingido", ""),
        "enviados": resumo_emissor.get("enviados", ""),
        "captured_packets": captured or "",
        "analyzed_packets": ultima.get("analyzed_packets", ""),
        "loss_fila": ultima.get("loss", {}).get("queue", "") if ultima.get("loss") else "",
        "loss_kernel": ultima.get("loss", {}).get("dropped_by_kernel", "") if ultima.get("loss") else "",
        "queue_high_water": ultima.get("queue", {}).get("high_water", "") if ultima.get("queue") else "",
        "observacao": observacao,
    })
    arquivo_m_aberto.flush()
    for t_s, rss in resumo_rss.get("serie_s_bytes", []):
        escritor_rss.writerow({"id_teste": id_teste, "t_s": f"{t_s:.3f}", "rss_bytes": rss})
    arquivo_rss_aberto.flush()


def main() -> None:
    global DADOS, SAIDAS, TABELA, TABELA_RSS
    analisador = argparse.ArgumentParser()
    analisador.add_argument("--continuar", action="store_true")
    analisador.add_argument("--limite", type=int, default=None)
    analisador.add_argument("--piloto", action="store_true",
                           help="grava em 01_dados_brutos/extras/piloto_m/ em vez do M.csv oficial")
    argumentos = analisador.parse_args()

    if argumentos.piloto:
        DADOS = RAIZ_CAMPANHA / "01_dados_brutos" / "extras" / "piloto_m"
        SAIDAS = DADOS / "saidas"
        TABELA = DADOS / "M.csv"
        TABELA_RSS = DADOS / "M_serie_rss.csv"

    montar_par_veth(INTERFACE_EMISSOR, INTERFACE_MONITOR)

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
