"""Leitura de arquivos de captura PCAP/PCAPNG.

Implementa leitores usando apenas a biblioteca padrão (struct).
Não requer privilégios de root: lê arquivos existentes em disco.

Formato PCAP:
  - Cabecalho global (24 bytes): magic, versão, fuso, sigfigs, snaplen, linktype
  - Registros de pacote (16 bytes cada): ts_sec, ts_usec, incl_len, orig_len, dados

Formato PCAPNG (suporte mínimo, incremental):
  - Section Header Block (SHB)
  - Interface Description Block (IDB)
  - Enhanced Packet Block (EPB)
  - Simple Packet Block (SPB)

Suporta linktype 1 (Ethernet) e 101 (raw IP).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import BinaryIO, Iterator


PCAP_MAGIC_LE = 0xA1B2C3D4
PCAP_MAGIC_BE = 0xA1B23C4D
PCAP_MAGIC_LE_NS = 0xA1B23C4D
PCAP_VERSION_MAJOR = 2
PCAP_VERSION_MINOR = 4

PCAPNG_SHB_MAGIC = 0x0A0D0D0A
PCAPNG_BLOCK_IDB = 0x00000001
PCAPNG_BLOCK_EPB = 0x00000006
PCAPNG_BLOCK_SPB = 0x00000003
PCAPNG_BYTE_ORDER_MAGIC = 0x1A2B3C4D

LINKTYPE_ETHERNET = 1
LINKTYPE_RAW_IP = 101


@dataclass(frozen=True)
class PcapPacket:
    """Um pacote lido de um arquivo de captura."""

    index: int
    timestamp_sec: int
    timestamp_usec: int
    captured_len: int
    original_len: int
    data: bytes
    interface_id: int = 0

    @property
    def timestamp(self) -> float:
        return self.timestamp_sec + self.timestamp_usec / 1_000_000.0


@dataclass(frozen=True)
class PcapFile:
    """Metadados e pacotes de uma captura PCAP/PCAPNG."""

    magic: int
    version_major: int
    version_minor: int
    thiszone: int
    sigfigs: int
    snaplen: int
    linktype: int
    packets: tuple[PcapPacket, ...]
    format: str = "pcap"
    warnings: tuple[str, ...] = ()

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
    """Erro ao ler um arquivo de captura."""


def _read_global_header(data: bytes) -> tuple[int, int, int, int, int, int, int, str, int]:
    """Lê o cabeçalho global PCAP (24 bytes)."""
    if len(data) < 24:
        raise PcapReadError("arquivo PCAP muito pequeno para cabeçalho global")

    magic = struct.unpack_from("<I", data, 0)[0]

    if magic == PCAP_MAGIC_LE:
        endian = "<"
    elif magic in (PCAP_MAGIC_BE, 0xD4C3B2A1):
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
        endian,
        24,
    )


def _iter_pcap_packets_from_stream(
    stream: BinaryIO,
) -> tuple[int, int, int, int, int, int, int, str, list[PcapPacket], list[str]]:
    header = stream.read(24)
    (
        magic,
        version_major,
        version_minor,
        thiszone,
        sigfigs,
        snaplen,
        linktype,
        endian,
        _offset,
    ) = _read_global_header(header)

    packets: list[PcapPacket] = []
    warnings: list[str] = []
    index = 0
    while True:
        record_header = stream.read(16)
        if not record_header:
            break
        if len(record_header) < 16:
            warnings.append("pacote truncado no final do arquivo PCAP")
            break
        ts_sec, ts_usec, incl_len, orig_len = struct.unpack(f"{endian}IIII", record_header)
        if incl_len > snaplen and snaplen > 0:
            warnings.append(f"pacote {index} com incl_len maior que snaplen")
        packet_data = stream.read(incl_len)
        if len(packet_data) < incl_len:
            warnings.append(f"pacote {index} truncado: dados incompletos")
            break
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

    return (
        magic,
        version_major,
        version_minor,
        thiszone,
        sigfigs,
        snaplen,
        linktype,
        endian,
        packets,
        warnings,
    )


def _read_exact(stream: BinaryIO, size: int) -> bytes:
    data = stream.read(size)
    if len(data) != size:
        raise PcapReadError("arquivo de captura truncado")
    return data


def _iter_pcapng_from_stream(
    stream: BinaryIO,
    first_block_header: bytes,
) -> tuple[int, int, list[PcapPacket], list[str]]:
    # first_block_header contains block_type + total_length (8 bytes)
    block_type, block_total_length = struct.unpack("<II", first_block_header)
    if block_type != PCAPNG_SHB_MAGIC:
        raise PcapReadError("arquivo PCAPNG sem Section Header Block")
    if block_total_length < 24:
        raise PcapReadError("SHB PCAPNG inválido")
    rest = _read_exact(stream, block_total_length - 8)
    body = rest[:-4]  # strip trailing total length
    bom = struct.unpack_from("<I", body, 0)[0]
    if bom == PCAPNG_BYTE_ORDER_MAGIC:
        endian = "<"
    elif bom == 0x4D3C2B1A:
        endian = ">"
    else:
        raise PcapReadError("byte-order magic PCAPNG inválido")
    # if endian is big, reinterpret total_length from SHB? rare; handle by trusting bom only.

    packets: list[PcapPacket] = []
    warnings: list[str] = []
    interface_linktypes: list[int] = []
    index = 0

    while True:
        header = stream.read(8)
        if not header:
            break
        if len(header) < 8:
            warnings.append("bloco PCAPNG truncado no final do arquivo")
            break
        block_type = struct.unpack(f"{endian}I", header[:4])[0]
        block_total_length = struct.unpack(f"{endian}I", header[4:8])[0]
        if block_total_length < 12:
            raise PcapReadError("bloco PCAPNG com tamanho inválido")
        remaining = block_total_length - 8
        block_body_and_tail = stream.read(remaining)
        if len(block_body_and_tail) < remaining:
            warnings.append("bloco PCAPNG truncado no final do arquivo")
            break
        body = block_body_and_tail[:-4]
        trailing_length = struct.unpack(f"{endian}I", block_body_and_tail[-4:])[0]
        if trailing_length != block_total_length:
            warnings.append("bloco PCAPNG com tamanho final inconsistente")

        if block_type == PCAPNG_BLOCK_IDB:
            if len(body) >= 8:
                linktype, _reserved, _snaplen = struct.unpack_from(f"{endian}HHI", body, 0)
                interface_linktypes.append(linktype)
            else:
                interface_linktypes.append(LINKTYPE_ETHERNET)
                warnings.append("IDB PCAPNG incompleto; assumindo Ethernet")
        elif block_type == PCAPNG_BLOCK_EPB:
            if len(body) < 20:
                warnings.append("EPB PCAPNG incompleto")
            else:
                interface_id, ts_high, ts_low, captured_len, original_len = struct.unpack_from(
                    f"{endian}IIIII", body, 0
                )
                packet_data_start = 20
                packet_data_end = packet_data_start + captured_len
                if packet_data_end > len(body):
                    warnings.append(f"EPB {index} truncado")
                else:
                    packet_data = body[packet_data_start:packet_data_end]
                    timestamp_64 = (ts_high << 32) | ts_low
                    packets.append(
                        PcapPacket(
                            index=index,
                            timestamp_sec=timestamp_64 // 1_000_000,
                            timestamp_usec=timestamp_64 % 1_000_000,
                            captured_len=captured_len,
                            original_len=original_len,
                            data=packet_data,
                            interface_id=interface_id,
                        )
                    )
                    index += 1
        elif block_type == PCAPNG_BLOCK_SPB:
            if not interface_linktypes:
                warnings.append("SPB sem IDB conhecido; pacote ignorado")
            elif len(body) >= 4:
                original_len = struct.unpack_from(f"{endian}I", body, 0)[0]
                packet_data = body[4:4 + original_len]
                packets.append(
                    PcapPacket(
                        index=index,
                        timestamp_sec=0,
                        timestamp_usec=0,
                        captured_len=len(packet_data),
                        original_len=original_len,
                        data=packet_data,
                        interface_id=0,
                    )
                )
                index += 1
        # Outros blocos são ignorados com segurança.

    linktype = interface_linktypes[0] if interface_linktypes else LINKTYPE_ETHERNET
    return linktype, index, packets, warnings


def read_pcap(file_path: str) -> PcapFile:
    """Lê um arquivo PCAP por streaming de registros (sem carregar tudo em um blob)."""
    with open(file_path, "rb") as file_handle:
        return parse_pcap_stream(file_handle)


def read_capture(file_path: str) -> PcapFile:
    """Lê PCAP ou PCAPNG (suporte mínimo) por streaming."""
    with open(file_path, "rb") as file_handle:
        prefix = file_handle.read(8)
        if len(prefix) < 4:
            raise PcapReadError("arquivo de captura muito pequeno")
        magic = struct.unpack_from("<I", prefix, 0)[0]
        file_handle.seek(0)
        if magic == PCAPNG_SHB_MAGIC:
            return parse_pcapng_stream(file_handle)
        return parse_pcap_stream(file_handle)


def parse_pcap_stream(stream: BinaryIO) -> PcapFile:
    """Parseia PCAP a partir de stream."""
    (
        magic,
        version_major,
        version_minor,
        thiszone,
        sigfigs,
        snaplen,
        linktype,
        _endian,
        packets,
        warnings,
    ) = _iter_pcap_packets_from_stream(stream)
    return PcapFile(
        magic=magic,
        version_major=version_major,
        version_minor=version_minor,
        thiszone=thiszone,
        sigfigs=sigfigs,
        snaplen=snaplen,
        linktype=linktype,
        packets=tuple(packets),
        format="pcap",
        warnings=tuple(warnings),
    )


def parse_pcapng_stream(stream: BinaryIO) -> PcapFile:
    """Parseia PCAPNG a partir de stream (suporte mínimo)."""
    first = stream.read(8)
    if len(first) < 8:
        raise PcapReadError("arquivo PCAPNG muito pequeno")
    linktype, _count, packets, warnings = _iter_pcapng_from_stream(stream, first)
    return PcapFile(
        magic=PCAPNG_SHB_MAGIC,
        version_major=1,
        version_minor=0,
        thiszone=0,
        sigfigs=0,
        snaplen=0,
        linktype=linktype,
        packets=tuple(packets),
        format="pcapng",
        warnings=tuple(warnings),
    )


def parse_pcap_bytes(data: bytes) -> PcapFile:
    """Compatibilidade: parseia bytes PCAP."""
    import io

    return parse_pcap_stream(io.BytesIO(data))


def parse_pcapng_bytes(data: bytes) -> PcapFile:
    """Parseia bytes PCAPNG."""
    import io

    return parse_pcapng_stream(io.BytesIO(data))


def iter_packets(pcap: PcapFile) -> Iterator[PcapPacket]:
    """Itera sobre os pacotes de um arquivo de captura."""
    yield from pcap.packets
