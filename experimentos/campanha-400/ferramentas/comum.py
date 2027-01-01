"""Utilidades compartilhadas pelos geradores e pelo executor da campanha-400."""

from __future__ import annotations

import hashlib
import json
import struct
import subprocess
import time
from pathlib import Path


def escrever_pcap(caminho: Path, frames: list[bytes], *, linktype: int = 1) -> dict:
    """Grava pcap clássico (não pcapng) e devolve {"packets", "bytes", "sha256"}."""
    caminho.parent.mkdir(parents=True, exist_ok=True)
    total_bytes = 0
    with open(caminho, "wb") as arquivo:
        arquivo.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, linktype))
        for indice, quadro in enumerate(frames):
            arquivo.write(struct.pack("<IIII", 1_700_000_000 + indice // 100_000,
                                      indice % 100_000 * 10, len(quadro), len(quadro)))
            arquivo.write(quadro)
            total_bytes += len(quadro)
    digest = hashlib.sha256(caminho.read_bytes()).hexdigest()
    return {"packets": len(frames), "bytes": total_bytes, "sha256": digest}


def sha256_arquivo(caminho: Path) -> str:
    with open(caminho, "rb") as arquivo:
        return hashlib.sha256(arquivo.read()).hexdigest()


def sha256_texto(texto: str) -> str:
    return hashlib.sha256(texto.encode("utf-8")).hexdigest()


def rodar(comando: list[str], *, entrada: bytes | None = None, tempo_limite: float | None = None,
         verificar: bool = False) -> subprocess.CompletedProcess:
    return subprocess.run(comando, input=entrada, capture_output=True, timeout=tempo_limite,
                          check=verificar)


def gravar_json(caminho: Path, valor: object) -> None:
    caminho.parent.mkdir(parents=True, exist_ok=True)
    caminho.write_text(json.dumps(valor, ensure_ascii=False, indent=1, sort_keys=True),
                       encoding="utf-8")


def agora_utc_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + "Z"


def carga_maquina() -> str:
    try:
        import os
        return ",".join(f"{v:.2f}" for v in os.getloadavg())
    except OSError:
        return ""


def temperatura_cpu() -> str:
    for zona in sorted(Path("/sys/class/thermal").glob("thermal_zone*")):
        try:
            milicelsius = int((zona / "temp").read_text().strip())
            return f"{milicelsius / 1000:.1f}"
        except (OSError, ValueError):
            continue
    return ""


def commit_nexus() -> str:
    resultado = rodar(["git", "rev-parse", "HEAD"])
    return resultado.stdout.decode().strip() if resultado.returncode == 0 else ""


# Esquema compartilhado de M.csv: M1 e M2 são subcampanhas da mesma campanha
# M (ver PROTOCOLO.md seção 5.1) e escrevem na mesma tabela; cada subcampanha
# deixa em branco as colunas que não produz.
COLUNAS_M = [
    "id_teste", "campanha", "condicao", "repeticao", "tentativa", "semente",
    "ordem_execucao", "inicio_utc", "fim_utc", "commit_nexus", "sha256_entrada",
    "comando", "codigo_retorno", "status", "carga_maquina_antes", "temperatura_cpu",
    "arquivo_saida_bruta", "sha256_saida_bruta",
    "rss_inicial_bytes", "rss_pico_bytes", "rss_final_bytes",
    "mib_por_mil_pacotes", "mib_por_mil_fluxos", "inclinacao_terco_final_bytes_s",
    "buffered_stream_bytes", "evicted_flows",
    "taxa_alvo_pps", "taxa_real_pps", "taxa_nao_atingida", "enviados",
    "captured_packets", "analyzed_packets", "loss_fila", "loss_kernel",
    "queue_high_water", "observacao",
]
COLUNAS_RSS = ["id_teste", "t_s", "rss_bytes"]

COLUNAS_V = [
    "id_teste", "campanha", "condicao", "repeticao", "tentativa", "semente",
    "ordem_execucao", "inicio_utc", "fim_utc", "commit_nexus", "sha256_entrada",
    "comando", "codigo_retorno", "status", "carga_maquina_antes", "temperatura_cpu",
    "arquivo_saida_bruta", "sha256_saida_bruta",
    "taxa_alvo_pps", "taxa_real_pps", "taxa_nao_atingida", "enviados",
    "captured_packets", "analyzed_packets", "packets_per_second_nexus",
    "taxa_pela_janela_pps", "loss_fila", "loss_kernel", "loss_interface",
    "queue_high_water", "queue_capacity", "tempo_esvaziar_fila_s",
    "latencia_fila_media_s", "latencia_fila_p50_s", "latencia_fila_p99_s",
    "latencia_fila_max_s", "latencia_proc_media_s", "latencia_proc_p50_s",
    "latencia_proc_p99_s", "latencia_proc_max_s", "cpu_seconds", "cpu_percent",
    "observacao",
]
COLUNAS_V_SERIE = ["id_teste", "t_s", "captured_packets", "analyzed_packets",
                   "queue_depth", "loss_fila", "loss_kernel"]
