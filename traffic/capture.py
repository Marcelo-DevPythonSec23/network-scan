"""Captura de tráfego de rede em tempo real.

A captura em tempo real requer privilégios para raw sockets (root).
Quando não disponível, fornece uma mensagem clara informando a limitação.
"""

from __future__ import annotations

import socket
from dataclasses import dataclass
from typing import Callable


@dataclass(frozen=True)
class LivePacket:
    """Um pacote capturado em tempo real."""

    timestamp: float
    data: bytes
    linktype: int
    original_len: int | None = None  # tamanho no fio, quando difere do capturado


class CaptureError(Exception):
    """Erro na captura de tráfego."""


class PrivilegeError(CaptureError):
    """Privilégios insuficientes para captura em tempo real."""


def _has_raw_socket_privilege() -> bool:
    """Verifica se é possível abrir um raw socket (requer root na maioria dos sistemas)."""
    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
        sock.close()
        return True
    except (OSError, PermissionError):
        return False
    except AttributeError:
        # AF_PACKET não disponível (não-Linux)
        return False


def start_live_capture(
    interface: str | None = None,
    timeout: float = 10.0,
    max_packets: int = 1000,
    on_packet: Callable[[LivePacket], None] | None = None,
) -> list[LivePacket]:
    """Inicia uma captura de pacotes em tempo real.

    Requer privilégios de root para raw sockets. Se não disponível, levanta
    PrivilegeError com mensagem clara.

    Args:
        interface: Nome da interface de rede (ex.: 'eth0'). None = qualquer.
        timeout: Duração máxima da captura em segundos.
        max_packets: Número máximo de pacotes a capturar.
        on_packet: Callback chamado para cada pacote capturado.

    Returns:
        Lista de pacotes capturados.
    """
    if not _has_raw_socket_privilege():
        raise PrivilegeError(
            "captura de tráfego em tempo real requer privilégios de root "
            "(raw sockets). Use leitura de arquivos PCAP como alternativa."
        )

    packets: list[LivePacket] = []
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
    sock.settimeout(1.0)

    if interface:
        try:
            sock.bind((interface, 0))
        except OSError as exc:
            sock.close()
            raise CaptureError(f"não foi possível vincular à interface {interface}: {exc}")

    import time as _time
    start = _time.time()

    try:
        while len(packets) < max_packets:
            if _time.time() - start > timeout:
                break
            try:
                raw_data, _ = sock.recvfrom(65535)
            except socket.timeout:
                continue
            pkt = LivePacket(
                timestamp=_time.time(),
                data=raw_data,
                linktype=1,  # Ethernet
            )
            packets.append(pkt)
            if on_packet:
                on_packet(pkt)
    finally:
        sock.close()

    return packets


def is_capture_available() -> bool:
    """Retorna True se a captura em tempo real está disponível (root + raw sockets)."""
    return _has_raw_socket_privilege()


def list_interfaces() -> list[dict]:
    """Lista interfaces de rede locais (best effort, sem root)."""
    import os

    base = "/sys/class/net"
    results: list[dict] = []
    if not os.path.isdir(base):
        return results
    for name in sorted(os.listdir(base)):
        iface = {"name": name, "available": False, "is_up": False, "mac": None, "mtu": None}
        iface_path = os.path.join(base, name)
        operstate = os.path.join(iface_path, "operstate")
        address = os.path.join(iface_path, "address")
        mtu_path = os.path.join(iface_path, "mtu")
        try:
            with open(operstate, "r", encoding="utf-8") as fh:
                state = fh.read().strip()
            iface["is_up"] = state == "up"
            iface["state"] = state
        except OSError:
            iface["state"] = "unknown"
        try:
            with open(address, "r", encoding="utf-8") as fh:
                iface["mac"] = fh.read().strip() or None
        except OSError:
            pass
        try:
            with open(mtu_path, "r", encoding="utf-8") as fh:
                iface["mtu"] = int(fh.read().strip())
        except (OSError, ValueError):
            pass
        iface["available"] = True
        results.append(iface)
    return results


def write_pcap(path: str, packets: list[LivePacket], *, linktype: int = 1) -> None:
    """Escreve pacotes capturados em arquivo PCAP (little-endian)."""
    import struct

    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, linktype))
        for pkt in packets:
            ts = float(getattr(pkt, "timestamp", 0.0))
            sec = int(ts)
            usec = min(round((ts - sec) * 1_000_000), 999_999)
            data = bytes(getattr(pkt, "data", b""))
            original_len = max(getattr(pkt, "original_len", None) or 0, len(data))
            fh.write(struct.pack("<IIII", sec, usec, len(data), original_len))
            fh.write(data)
