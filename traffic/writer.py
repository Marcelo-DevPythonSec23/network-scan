"""Escrita incremental de PCAP e PCAPNG preservando os metadados possíveis."""

from __future__ import annotations

import os
import struct
from ipaddress import ip_address
from typing import BinaryIO, Iterable, Literal

from traffic.pcap import CaptureInterface, CaptureMetadata, PcapPacket, packet_linktype

APPLICATION = "network-scan traffic"
CaptureFormat = Literal["pcap", "pcapng"]


class CaptureWriteError(ValueError):
    """O formato de destino não representa o conteúdo."""


def _nanoseconds(packet: PcapPacket) -> int:
    if packet.timestamp_ns is not None:
        return packet.timestamp_ns
    return packet.timestamp_sec * 1_000_000_000 + packet.timestamp_usec * 1000


class PcapWriter:
    """PCAP com nanossegundos: um só linktype, sem comentários nem interfaces."""

    def __init__(self, stream: BinaryIO, *, linktype: int = 1, snaplen: int = 262144) -> None:
        self._stream = stream
        self._linktype = linktype
        self.packets = 0
        stream.write(struct.pack("<IHHiIII", 0xA1B23C4D, 2, 4, 0, 0, snaplen, linktype))

    def write(self, packet: PcapPacket) -> None:
        if packet_linktype(packet, self._linktype) != self._linktype:
            raise CaptureWriteError("PCAP aceita um único linktype; use o formato pcapng")
        seconds, fraction = divmod(_nanoseconds(packet), 1_000_000_000)
        if not 0 <= seconds <= 0xFFFFFFFF:
            raise CaptureWriteError("instante fora do alcance do PCAP; use o formato pcapng")
        size = len(packet.data)
        self._stream.write(struct.pack("<IIII", seconds, fraction, size,
                                       max(packet.original_len, size)))
        self._stream.write(packet.data)
        self.packets += 1

    def close(self) -> None:
        """Nada a acrescentar: o arquivo já está completo."""


class PcapngWriter:
    """PCAPNG com várias interfaces, comentários, nomes e estatísticas."""

    def __init__(self, stream: BinaryIO, metadata: CaptureMetadata | None = None, *,
                 linktype: int = 1, comment: str | None = None,
                 include_secrets: bool = False) -> None:
        self._stream = stream
        self._linktype = linktype
        self._metadata = metadata or CaptureMetadata()
        self._map: dict[tuple[int, int], int] = {}
        self._interfaces: list[CaptureInterface | None] = []
        self.packets = 0
        options = [(4, APPLICATION.encode())]
        if comment:
            options.insert(0, (1, comment.encode()))
        self._block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)
                    + self._options(options))
        if include_secrets:
            for kind, data in self._metadata.secrets:
                self._block(10, struct.pack("<II", kind, len(data)) + data)

    @staticmethod
    def _options(items: Iterable[tuple[int, bytes]]) -> bytes:
        encoded = b"".join(
            struct.pack("<HH", code, len(value[:65535])) + value[:65535]
            + b"\0" * (-len(value[:65535]) % 4) for code, value in items)
        return encoded + b"\0\0\0\0" if encoded else b""

    def _block(self, kind: int, body: bytes) -> None:
        body += b"\0" * (-len(body) % 4)
        size = struct.pack("<I", len(body) + 12)
        self._stream.write(struct.pack("<I", kind) + size + body + size)

    def _interface(self, packet: PcapPacket) -> int:
        linktype = packet_linktype(packet, self._linktype)
        key = (packet.interface_id, linktype)
        number = self._map.get(key)
        if number is not None:
            return number
        known = self._metadata.interfaces
        source = known[packet.interface_id] if packet.interface_id < len(known) else None
        options = [(9, b"\x09")]  # if_tsresol: nanossegundos
        if source is not None:
            for code, text in ((2, source.name), (3, source.description), (12, source.os)):
                if text:
                    options.append((code, text.encode()))
            if source.filter:
                options.append((11, b"\0" + source.filter.encode()))
            options += [(1, comment.encode()) for comment in source.comments]
        self._block(1, struct.pack("<HHI", linktype, 0, source.snaplen if source else 0)
                    + self._options(options))
        self._interfaces.append(source)
        self._map[key] = len(self._interfaces) - 1
        return self._map[key]

    def write(self, packet: PcapPacket, comments: Iterable[str] = ()) -> None:
        number, stamp, size = self._interface(packet), _nanoseconds(packet), len(packet.data)
        if stamp < 0:
            raise CaptureWriteError("instante anterior a 1970 não é representável")
        notes = [(1, text.encode()) for text in (*packet.comments, *comments)]
        self._block(6, struct.pack("<IIIII", number, stamp >> 32, stamp & 0xFFFFFFFF, size,
                                   max(packet.original_len, size))
                    + packet.data + b"\0" * (-size % 4) + self._options(notes))
        self.packets += 1

    def close(self) -> None:
        """Grava nomes e estatísticas, que podem surgir só no fim da leitura."""
        records = b""
        for address, names in self._metadata.names.items():
            raw = ip_address(address).packed
            value = raw + b"".join(name.encode() + b"\0" for name in names)
            if len(value) <= 65535:
                records += (struct.pack("<HH", 1 if len(raw) == 4 else 2, len(value)) + value
                            + b"\0" * (-len(value) % 4))
        if records:
            self._block(4, records + b"\0\0\0\0")
        codes = {"received": 4, "dropped_by_interface": 5, "accepted_by_filter": 6,
                 "dropped_by_os": 7, "delivered": 8}
        for number, source in enumerate(self._interfaces):
            if source is not None and source.statistics:
                self._block(5, struct.pack("<III", number, 0, 0) + self._options(
                    (codes[key], struct.pack("<Q", value))
                    for key, value in source.statistics.items()))


def format_for(path: str, requested: str | None = None) -> CaptureFormat:
    if requested in ("pcap", "pcapng"):
        return "pcap" if requested == "pcap" else "pcapng"
    return "pcap" if path.lower().endswith((".pcap", ".cap")) else "pcapng"


def open_exclusive(path: str, *, overwrite: bool = False) -> BinaryIO:
    """Cria o arquivo só para o dono; sobrescrever exige pedido explícito."""
    flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if overwrite else os.O_EXCL)
    return os.fdopen(os.open(path, flags, 0o600), "wb")


def make_writer(stream: BinaryIO, kind: CaptureFormat, *, linktype: int = 1,
                metadata: CaptureMetadata | None = None, comment: str | None = None,
                include_secrets: bool = False) -> PcapWriter | PcapngWriter:
    if kind == "pcap":
        return PcapWriter(stream, linktype=linktype)
    return PcapngWriter(stream, metadata, linktype=linktype, comment=comment,
                        include_secrets=include_secrets)
