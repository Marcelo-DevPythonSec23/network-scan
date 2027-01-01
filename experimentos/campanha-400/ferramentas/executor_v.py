"""Executor da campanha V (velocidade de análise ao vivo): mesma infraestrutura
de rede de M2 (par veth, emissor e monitor em processo/núcleo separados),
estatísticas em série fina (1 s) para medir o tempo de esvaziar a fila
depois do fim do envio.

Tem de rodar dentro de ``unshare -Urn``:

    unshare -Urn python3 executor_v.py --continuar

Resultado principal (seção 3.2 do PROTOCOLO.md): maior taxa sem perda e a
curva completa de perda por taxa — calculados na análise (Fase 5), não
aqui; este executor só grava a medida bruta.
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

from amostrador_rss import AmostradorRSS  # noqa: E402
from comum import COLUNAS_V, COLUNAS_V_SERIE  # noqa: E402
from comum import agora_utc_iso, carga_maquina, commit_nexus, sha256_texto  # noqa: E402
from comum import temperatura_cpu  # noqa: E402
from rede_isolada import montar_par_veth  # noqa: E402

DADOS = RAIZ_CAMPANHA / "01_dados_brutos" / "V_velocidade_live"
SAIDAS = DADOS / "saidas"
TABELA = DADOS / "V.csv"
TABELA_SERIE = DADOS / "V_serie.csv"
COLUNAS = COLUNAS_V

NUCLEO_MONITOR = "0"
NUCLEO_EMISSOR = "1"
INTERFACE_MONITOR = "veth1"
INTERFACE_EMISSOR = "veth0"
INTERVALO_ESTATISTICAS_S = 1
MARGEM_DRENO_S = 8  # tempo extra depois do fim do envio para a fila esvaziar e aparecer na série


def ja_feitos() -> set[str]:
    if not TABELA.is_file():
        return set()
    with open(TABELA, newline="", encoding="utf-8") as arquivo:
        return {linha["id_teste"] for linha in csv.DictReader(arquivo)
               if linha["status"] != "falha_ambiente"}


def carregar_plano() -> list[dict]:
    caminho = RAIZ_CAMPANHA / "00_protocolo" / "plano_execucao.csv"
    with open(caminho, newline="", encoding="utf-8") as arquivo:
        linhas = [linha for linha in csv.DictReader(arquivo) if linha["campanha"] == "V"]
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


def tempo_esvaziar_fila(serie_estatisticas: list[dict], t_fim_envio: float) -> float | None:
    """Primeiro instante, após o fim do envio, em que a fila aparece vazia."""
    posteriores = [e for e in serie_estatisticas if e["elapsed_seconds"] >= t_fim_envio]
    for evento in posteriores:
        if evento.get("queue", {}).get("depth", 1) == 0:
            return evento["elapsed_seconds"] - t_fim_envio
    return None


def executar_um(linha_plano: dict, tentativa: int, escritor_v, escritor_serie,
                arquivo_v_aberto, arquivo_serie_aberto) -> None:
    id_teste = linha_plano["id_teste"]
    condicao = json.loads(linha_plano["condicao"])
    taxa, perfil, duracao = condicao["taxa_pps"], condicao["perfil"], condicao["duracao_s"]
    semente = int(linha_plano["semente"])

    carga_antes = carga_maquina()
    temp_antes = temperatura_cpu()
    inicio_utc = agora_utc_iso()
    status, observacao = "ok", ""
    resumo_emissor: dict = {}
    t_envio_fim: float | None = None

    duracao_total_monitor = duracao + MARGEM_DRENO_S + 5
    comando_monitor = ["taskset", "-c", NUCLEO_MONITOR, sys.executable, "main.py", "traffic",
                       "monitor", "--interface", INTERFACE_MONITOR, "--duration",
                       str(duracao_total_monitor), "--statistics-interval",
                       str(INTERVALO_ESTATISTICAS_S)]
    monitor = subprocess.Popen(comando_monitor, cwd=RAIZ_REPO, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, text=True)
    t_inicio_relogio_monitor = time.monotonic()
    rss_pico = None
    if not esperar_evento_start(monitor):
        monitor.kill()
        status, observacao = "falha_ambiente", "monitor não emitiu evento start a tempo"
        linhas_saida = []
    else:
        amostrador = AmostradorRSS(monitor.pid, intervalo_s=0.5)
        amostrador.iniciar()
        comando_emissor = ["taskset", "-c", NUCLEO_EMISSOR, sys.executable, "emissor_live.py",
                           INTERFACE_EMISSOR, perfil, str(taxa), str(duracao), str(semente)]
        t_envio_inicio = time.monotonic() - t_inicio_relogio_monitor
        try:
            resultado_emissor = subprocess.run(comando_emissor, cwd=Path(__file__).resolve().parent,
                                               capture_output=True, text=True, timeout=duracao + 30,
                                               check=True)
            resumo_emissor = json.loads(resultado_emissor.stdout.strip().splitlines()[-1])
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, json.JSONDecodeError,
               IndexError) as exc:
            status, observacao = "falha_ambiente", f"emissor falhou: {exc}"
        t_envio_fim = time.monotonic() - t_inicio_relogio_monitor
        try:
            saida_monitor, _ = monitor.communicate(timeout=MARGEM_DRENO_S + 15)
        except subprocess.TimeoutExpired:
            monitor.kill()
            saida_monitor, _ = monitor.communicate()
            if status == "ok":
                status, observacao = "tempo_esgotado", "monitor não terminou a tempo"
        rss_resumo = amostrador.parar()
        rss_pico = rss_resumo.get("rss_pico_bytes")
        linhas_saida = [l for l in saida_monitor.splitlines() if l.strip()]

    fim_utc = agora_utc_iso()
    serie_estatisticas = []
    for linha in linhas_saida:
        try:
            evento = json.loads(linha)
        except json.JSONDecodeError:
            continue
        if evento.get("event") == "statistics":
            serie_estatisticas.append(evento)
    ultima = serie_estatisticas[-1] if serie_estatisticas else {}
    drenagem = tempo_esvaziar_fila(serie_estatisticas, t_envio_fim) if serie_estatisticas and \
        t_envio_fim is not None else None

    SAIDAS.mkdir(parents=True, exist_ok=True)
    arquivo_saida = SAIDAS / f"{id_teste}.stdout.json.gz"
    conteudo_saida = json.dumps({"emissor": resumo_emissor, "monitor_eventos": serie_estatisticas},
                                ensure_ascii=False)
    with gzip.open(arquivo_saida, "wt", encoding="utf-8") as gz:
        gz.write(conteudo_saida)
    sha_saida = sha256_texto(conteudo_saida)

    enviados = resumo_emissor.get("enviados")
    capturados = ultima.get("captured_packets")
    janela_s = resumo_emissor.get("segundos_reais")
    taxa_pela_janela = capturados / janela_s if capturados and janela_s else ""
    latencia_fila = ultima.get("latency_seconds", {}).get("queue", {})
    latencia_proc = ultima.get("latency_seconds", {}).get("processing", {})
    perda = ultima.get("loss", {})

    escritor_v.writerow({
        "id_teste": id_teste, "campanha": "V", "condicao": linha_plano["condicao"],
        "repeticao": linha_plano["repeticao"], "tentativa": tentativa, "semente": semente,
        "ordem_execucao": linha_plano["ordem_execucao"], "inicio_utc": inicio_utc,
        "fim_utc": fim_utc, "commit_nexus": commit_nexus(), "sha256_entrada": "",
        "comando": " ".join(comando_monitor) + " && emissor_live.py " + perfil,
        "codigo_retorno": monitor.returncode if monitor.returncode is not None else "",
        "status": status, "carga_maquina_antes": carga_antes, "temperatura_cpu": temp_antes,
        "arquivo_saida_bruta": str(arquivo_saida.relative_to(RAIZ_CAMPANHA)),
        "sha256_saida_bruta": sha_saida,
        "taxa_alvo_pps": taxa, "taxa_real_pps": resumo_emissor.get("taxa_real_pps", ""),
        "taxa_nao_atingida": resumo_emissor.get("alvo_nao_atingido", ""),
        "enviados": enviados or "", "captured_packets": capturados or "",
        "analyzed_packets": ultima.get("analyzed_packets", ""),
        "packets_per_second_nexus": ultima.get("packets_per_second", ""),
        "taxa_pela_janela_pps": taxa_pela_janela,
        "loss_fila": perda.get("queue", ""), "loss_kernel": perda.get("dropped_by_kernel", ""),
        "loss_interface": perda.get("dropped_by_interface", ""),
        "queue_high_water": ultima.get("queue", {}).get("high_water", ""),
        "queue_capacity": ultima.get("queue", {}).get("capacity", ""),
        "tempo_esvaziar_fila_s": drenagem if drenagem is not None else "",
        "latencia_fila_media_s": latencia_fila.get("mean", ""),
        "latencia_fila_p50_s": latencia_fila.get("p50_upper", ""),
        "latencia_fila_p99_s": latencia_fila.get("p99_upper", ""),
        "latencia_fila_max_s": latencia_fila.get("max", ""),
        "latencia_proc_media_s": latencia_proc.get("mean", ""),
        "latencia_proc_p50_s": latencia_proc.get("p50_upper", ""),
        "latencia_proc_p99_s": latencia_proc.get("p99_upper", ""),
        "latencia_proc_max_s": latencia_proc.get("max", ""),
        "cpu_seconds": ultima.get("cpu_seconds", ""), "cpu_percent": ultima.get("cpu_percent", ""),
        "observacao": observacao,
    })
    arquivo_v_aberto.flush()
    for evento in serie_estatisticas:
        escritor_serie.writerow({
            "id_teste": id_teste, "t_s": f"{evento['elapsed_seconds']:.3f}",
            "captured_packets": evento.get("captured_packets", ""),
            "analyzed_packets": evento.get("analyzed_packets", ""),
            "queue_depth": evento.get("queue", {}).get("depth", ""),
            "loss_fila": evento.get("loss", {}).get("queue", ""),
            "loss_kernel": evento.get("loss", {}).get("dropped_by_kernel", ""),
        })
    arquivo_serie_aberto.flush()


def main() -> None:
    global DADOS, SAIDAS, TABELA, TABELA_SERIE
    analisador = argparse.ArgumentParser()
    analisador.add_argument("--continuar", action="store_true")
    analisador.add_argument("--limite", type=int, default=None)
    analisador.add_argument("--piloto", action="store_true",
                           help="grava em 01_dados_brutos/extras/piloto_v/ em vez do V.csv oficial")
    argumentos = analisador.parse_args()

    if argumentos.piloto:
        DADOS = RAIZ_CAMPANHA / "01_dados_brutos" / "extras" / "piloto_v"
        SAIDAS = DADOS / "saidas"
        TABELA = DADOS / "V.csv"
        TABELA_SERIE = DADOS / "V_serie.csv"

    montar_par_veth(INTERFACE_EMISSOR, INTERFACE_MONITOR)

    DADOS.mkdir(parents=True, exist_ok=True)
    feitos = ja_feitos() if argumentos.continuar else set()
    plano = carregar_plano()
    pendentes = [linha for linha in plano if linha["id_teste"] not in feitos]
    if argumentos.limite:
        pendentes = pendentes[: argumentos.limite]

    tabela_existe = TABELA.is_file()
    serie_existe = TABELA_SERIE.is_file()
    with open(TABELA, "a", newline="", encoding="utf-8") as arquivo_v, \
         open(TABELA_SERIE, "a", newline="", encoding="utf-8") as arquivo_serie:
        escritor_v = csv.DictWriter(arquivo_v, fieldnames=COLUNAS)
        escritor_serie = csv.DictWriter(arquivo_serie, fieldnames=COLUNAS_V_SERIE)
        if not tabela_existe:
            escritor_v.writeheader()
        if not serie_existe:
            escritor_serie.writeheader()
        for indice, linha_plano in enumerate(pendentes, start=1):
            inicio = time.monotonic()
            executar_um(linha_plano, tentativa=1, escritor_v=escritor_v,
                       escritor_serie=escritor_serie, arquivo_v_aberto=arquivo_v,
                       arquivo_serie_aberto=arquivo_serie)
            print(f"[{indice}/{len(pendentes)}] {linha_plano['id_teste']} "
                 f"({time.monotonic() - inicio:.1f}s)", flush=True)


if __name__ == "__main__":
    main()
