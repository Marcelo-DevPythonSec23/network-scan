"""Captura de tráfego de rede em tempo real.

A captura em tempo real requer privilégios para raw sockets (root).
Quando não disponível, fornece uma mensagem clara informando a limitação.
"""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass
from typing import Callable, Literal


@dataclass(frozen=True)
class LivePacket:
    """Um pacote capturado em tempo real."""

    timestamp: float
    data: bytes
    linktype: int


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
