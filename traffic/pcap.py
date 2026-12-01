"""Leitura de arquivos de captura PCAP.

Implementa um leitor PCAP usando apenas a biblioteca padrão (struct).
Não requer privilégios de root: lê arquivos existentes em disco.

Formato PCAP (pacote padrão):
  - Cabecalho global (24 bytes): magic, versão, fuso, sigfigs, snaplen, linktype
  - Registros de pacote (16 bytes cada): ts_sec, ts_usec, incl_len, orig_len, dados

Suporta linktype 1 (Ethernet) e 101 (raw IP).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Iterator, Literal


PCAP_MAGIC_LE = 0xA1B2C3D4
PCAP_MAGIC_BE = 0xA1B23C4D
PCAP_VERSION_MAJOR = 2
PCAP_VERSION_MINOR = 4

LINKTYPE_ETHERNET = 1
LINKTYPE_RAW_IP = 101


@dataclass(frozen=True)
class PcapPacket:
    """Um pacote lido de um arquivo PCAP."""

    index: int
    timestamp_sec: int
    timestamp_usec: int
    captured_len: int
    original_len: int
    data: bytes

    @property
    def timestamp(self) -> float:
        return self.timestamp_sec + self.timestamp_usec / 1_000_000.0


@dataclass(frozen=True)
class PcapFile:
    """Metadados de um arquivo PCAP."""

    magic: int
    version_major: int
    version_minor: int
    thiszone: int
    sigfigs: int
    snaplen: int
    linktype: int
    packets: tuple[PcapPacket, ...]

    @property
    def packet_count(self) -> int:
        return len(self.packets)

    @property
    def is_ethernet(self) -> bool:
        return self.linktype == LINKTYPE_ETHERNET

    @property
    def is_raw_ip(self) -> bool:
        return self.linktype == LINKTYPE_RAW_IP


class PcapReadError(Exception):
    """Erro ao ler um arquivo PCAP."""


def _read_global_header(data: bytes) -> tuple[int, int, int, int, int, int, int, int]:
    """Lê o cabeçalho global PCAP (24 bytes).

    Retorna: (magic, version_major, version_minor, thiszone, sigfigs,
              snaplen, linktype, offset_de_dados)
    """
    if len(data) < 24:
        raise PcapReadError("arquivo PCAP muito pequeno para cabeçalho global")

    magic = struct.unpack_from("<I", data, 0)[0]

    if magic == PCAP_MAGIC_LE:
        endian = "<"
    elif magic == PCAP_MAGIC_BE:
        endian = ">"
    else:
        raise PcapReadError(f"magic number PCAP inválido: 0x{magic:08x}")

    version_major, version_minor = struct.unpack_from(f"{endian}HH", data, 4)
    thiszone, sigfigs, snaplen, linktype = struct.unpack_from(
        f"{endian}iiii", data, 8
    )

    return (
        magic,
        version_major,
        version_minor,
        thiszone,
        sigfigs,
        snaplen,
        linktype,
        24,
    )


def read_pcap(file_path: str) -> PcapFile:
    """Lê um arquivo PCAP e retorna suas metadados e pacotes."""
    with open(file_path, "rb") as f:
        data = f.read()

    (
        magic,
        version_major,
        version_minor,
        thiszone,
        sigfigs,
        snaplen,
        linktype,
        offset,
    ) = _read_global_header(data)

    packets: list[PcapPacket] = []
    index = 0
    pos = offset

    while pos < len(data):
        # Cada registro de pacote tem 16 bytes de cabeçalho + dados
        if pos + 16 > len(data):
            break
        ts_sec, ts_usec, incl_len, orig_len = struct.unpack_from(
            "<IIII", data, pos
        )
        pos += 16
        if pos + incl_len > len(data):
            break
        packet_data = data[pos : pos + incl_len]
        pos += incl_len

        packets.append(
            PcapPacket(
                index=index,
                timestamp_sec=ts_sec,
                timestamp_usec=ts_usec,
                captured_len=incl_len,
                original_len=orig_len,
                data=packet_data,
            )
        )
        index += 1

    return PcapFile(
        magic=magic,
        version_major=version_major,
        version_minor=version_minor,
        thiszone=thiszone,
        sigfigs=sigfigs,
        snaplen=snaplen,
        linktype=linktype,
        packets=tuple(packets),
    )


def iter_packets(pcap: PcapFile) -> Iterator[PcapPacket]:
    """Itera sobre os pacotes de um arquivo PCAP."""
    yield from pcap.packets
