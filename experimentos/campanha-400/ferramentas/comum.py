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


class CapturaAFPacket:
    """Captura quadros brutos numa interface via socket AF_PACKET. Substitui
    ``tcpdump -Z root``, que falha ao tentar ceder privilégio dentro de um
    namespace de usuário sem privilégio real (``PermissionError`` ao
    sinalizar o processo depois — ver DIARIO.md, DESVIO-002).

    Uso: ``iniciar_captura_af_packet()`` (bloqueia até o socket estar de
    fato vinculado e escutando) **antes** de começar a gerar tráfego, e só
    depois ``.finalizar()`` (depois do tráfego terminar). Ver DESVIO-007 em
    DIARIO.md: chamar a versão anterior (função única que dormia por
    ``duracao_s`` a partir de quando era chamada) DEPOIS de já ter iniciado
    o tráfego em outra thread é uma corrida — se o tráfego terminar antes
    de a thread de captura terminar de montar o socket, a captura perde
    tudo."""

    _SOL_PACKET = 263  # socket.SOL_PACKET não existe no módulo socket do CPython
    _PACKET_STATISTICS = 6

    def __init__(self, interface: str, *, bpf_porta_tcp: int | None = None):
        import socket
        import threading

        self._quadros: list[bytes] = []
        self._parar = threading.Event()
        self._pronta = threading.Event()
        self._bpf_porta_tcp = bpf_porta_tcp
        self._rx: "socket.socket | None" = None

        def capturar() -> None:
            rx = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
            # Buffer maior que o padrão (~208 KiB): várias conexões TCP em
            # paralelo sobre loopback podem gerar rajadas que o padrão não
            # absorve, causando descarte silencioso pelo kernel antes de a
            # thread Python (que compete pelo GIL com as threads de tráfego)
            # conseguir drenar — ver DESVIO-008 em DIARIO.md.
            rx.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 * 1024 * 1024)
            rx.bind((interface, 0))
            rx.settimeout(0.2)
            self._rx = rx
            self._pronta.set()
            while not self._parar.is_set():
                try:
                    dados = rx.recv(65536)
                except socket.timeout:
                    continue
                if bpf_porta_tcp is not None and not _parece_tcp_porta(dados, bpf_porta_tcp):
                    continue
                self._quadros.append(dados)

        self._thread = threading.Thread(target=capturar, daemon=True)
        self._thread.start()
        if not self._pronta.wait(timeout=2):
            raise RuntimeError("captura AF_PACKET não ficou pronta a tempo (socket não vinculou)")

    def estatisticas_kernel(self) -> dict:
        """``tp_packets``/``tp_drops`` reportados pelo próprio kernel
        (``PACKET_STATISTICS``) — zera a cada leitura. Chamar só depois de
        ``finalizar()`` para saber se o KERNEL descartou quadros antes de a
        thread Python consegui-los (descarte real, não erro de leitura)."""
        import struct
        if self._rx is None:
            return {"tp_packets": None, "tp_drops": None}
        bruto = self._rx.getsockopt(self._SOL_PACKET, self._PACKET_STATISTICS, 8)
        tp_packets, tp_drops = struct.unpack("II", bruto)
        return {"tp_packets": tp_packets, "tp_drops": tp_drops}

    def finalizar(self, destino, *, espera_final_s: float = 0.0) -> dict:
        """Espera ``espera_final_s`` (para pegar os últimos quadros, ex.:
        FIN/ACK atravessando ``tc netem``), para a captura e grava o pcap."""
        if espera_final_s:
            time.sleep(espera_final_s)
        self._parar.set()
        self._thread.join(timeout=2)
        estatisticas = self.estatisticas_kernel()

        destino.parent.mkdir(parents=True, exist_ok=True)
        with open(destino, "wb") as arquivo:
            arquivo.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
            for indice, quadro in enumerate(self._quadros):
                arquivo.write(struct.pack("<IIII", 1_700_000_000 + indice // 100_000,
                                          indice % 100_000 * 10, len(quadro), len(quadro)))
                arquivo.write(quadro)
        return {"packets": len(self._quadros), "kernel_tp_drops": estatisticas["tp_drops"]}


def iniciar_captura_af_packet(interface: str, *, bpf_porta_tcp: int | None = None) -> CapturaAFPacket:
    return CapturaAFPacket(interface, bpf_porta_tcp=bpf_porta_tcp)


def _parece_tcp_porta(quadro: bytes, porta: int) -> bool:
    """Filtro aproximado (sem BPF real): Ethernet + IPv4/IPv6 + TCP com a porta
    dada em origem ou destino. Usado só para reduzir ruído, não para
    correção — a contagem de verdade vem do JSON de side-channel do gerador."""
    if len(quadro) < 34:
        return False
    ethertype = quadro[12:14]
    if ethertype == b"\x08\x00":  # IPv4
        ihl = (quadro[14] & 0x0F) * 4
        protocolo = quadro[23]
        inicio_l4 = 14 + ihl
    elif ethertype == b"\x86\xdd":  # IPv6 (sem extensões, aproximado)
        protocolo = quadro[20]
        inicio_l4 = 14 + 40
    else:
        return True  # ARP etc.: deixa passar, é raro e pequeno
    if protocolo != 6 or len(quadro) < inicio_l4 + 4:
        return True
    sport, dport = struct.unpack(">HH", quadro[inicio_l4 : inicio_l4 + 4])
    return porta in (sport, dport)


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
