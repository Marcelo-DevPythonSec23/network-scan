"""Leitura de arquivos de captura PCAP/PCAPNG.

Implementa leitores usando apenas a biblioteca padrão (struct).
Não requer privilégios de root: lê arquivos existentes em disco.

Formato PCAP:
  - Cabecalho global (24 bytes): magic, versão, fuso, sigfigs, snaplen, linktype
  - Registros de pacote (16 bytes cada): ts_sec, ts_usec, incl_len, orig_len, dados

Formato PCAPNG: SHB, IDB, EPB, SPB, Packet Block obsoleto, NRB, ISB, DSB e
blocos personalizados; tipos desconhecidos são contados e ignorados.

:class:`CaptureReader` lê sob demanda e mantém em memória só os metadados;
``read_capture`` é o atalho que carrega todos os pacotes.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from ipaddress import ip_address
from typing import BinaryIO, Iterator


# Valores do magic quando os 4 primeiros bytes são lidos como little-endian.
PCAP_MAGIC_LE = 0xA1B2C3D4
PCAP_MAGIC_BE = 0xD4C3B2A1
PCAP_MAGIC_LE_NS = 0xA1B23C4D
PCAP_MAGIC_BE_NS = 0x4D3CB2A1
PCAP_VERSION_MAJOR = 2
PCAP_VERSION_MINOR = 4

PCAPNG_SHB_MAGIC = 0x0A0D0D0A
PCAPNG_BLOCK_IDB = 0x00000001
PCAPNG_BLOCK_EPB = 0x00000006
PCAPNG_BLOCK_SPB = 0x00000003
PCAPNG_BLOCK_PB = 0x00000002  # obsoleto, ainda encontrado em arquivos antigos
PCAPNG_BLOCK_NRB = 0x00000004
PCAPNG_BLOCK_ISB = 0x00000005
PCAPNG_BLOCK_DSB = 0x0000000A
PCAPNG_BLOCK_CUSTOM = 0x00000BAD
PCAPNG_BLOCK_CUSTOM_NOCOPY = 0x40000BAD
# Acima disso o comprimento é tratado como corrupção: evita reservar memória
# para um tamanho que o arquivo apenas declara.
MAX_RECORD = 64 * 1024 * 1024
_MAX_WARNINGS = 200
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
    linktype: int | None = None  # definido quando a interface de origem é conhecida
    timestamp_ns: int | None = None  # precisão original, quando disponível
    comments: tuple[str, ...] = ()

    @property
    def timestamp(self) -> float:
        return self.timestamp_sec + self.timestamp_usec / 1_000_000.0


def packet_linktype(packet: object, default: int) -> int:
    """Linktype do pacote; em PCAPNG cada interface pode ter o seu."""
    value = getattr(packet, "linktype", None)
    return default if value is None else value


@dataclass
class CaptureInterface:
    """Interface descrita na captura; o identificador é único no arquivo todo."""

    linktype: int
    snaplen: int = 0
    ticks_per_second: int = 1_000_000
    offset_seconds: int = 0
    section: int = 0
    name: str | None = None
    description: str | None = None
    filter: str | None = None
    os: str | None = None
    comments: tuple[str, ...] = ()
    statistics: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {key: value for key, value in vars(self).items() if value not in (None, (), {})}


@dataclass
class CaptureMetadata:
    """Tudo o que o arquivo informa além dos pacotes."""

    sections: list[dict] = field(default_factory=list)
    interfaces: list[CaptureInterface] = field(default_factory=list)
    names: dict[str, list[str]] = field(default_factory=dict)
    secrets: list[tuple[int, bytes]] = field(default_factory=list, repr=False)
    custom_blocks: int = 0
    unknown_blocks: dict[int, int] = field(default_factory=dict)

    def to_dict(self) -> dict:
        """Segredos aparecem só como tipo e tamanho: são chaves de sessão."""
        return {
            "sections": self.sections,
            "interfaces": [item.to_dict() for item in self.interfaces],
            "names": self.names,
            "decryption_secrets": [{"type": SECRET_TYPES.get(kind, f"0x{kind:08x}"),
                                    "bytes": len(data)} for kind, data in self.secrets],
            "custom_blocks": self.custom_blocks,
            "unknown_blocks": {f"0x{kind:08x}": count
                               for kind, count in self.unknown_blocks.items()},
        }


SECRET_TYPES = {0x544C534B: "TLS Key Log", 0x57474B4C: "WireGuard Key Log",
                0x5353484B: "SSH Key Log"}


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
    metadata: "CaptureMetadata" = field(default_factory=lambda: CaptureMetadata())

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

    if magic in (PCAP_MAGIC_LE, PCAP_MAGIC_LE_NS):
        endian = "<"
    elif magic in (PCAP_MAGIC_BE, PCAP_MAGIC_BE_NS):
        endian = ">"
    else:
        raise PcapReadError(f"magic number PCAP inválido: 0x{magic:08x}")

    version_major, version_minor = struct.unpack_from(f"{endian}HH", data, 4)
    thiszone, sigfigs, snaplen, linktype = struct.unpack_from(
        f"{endian}iIII", data, 8
    )
    # Os 16 bits altos do campo carregam metadados de FCS, não o linktype.
    linktype &= 0xFFFF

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


def _read_exact(stream: BinaryIO, size: int) -> bytes:
    data = stream.read(size)
    if len(data) != size:
        raise PcapReadError("arquivo de captura truncado")
    return data


def _pcapng_section_endian(byte_order_magic: bytes) -> str:
    if byte_order_magic == b"\x4d\x3c\x2b\x1a":
        return "<"
    if byte_order_magic == b"\x1a\x2b\x3c\x4d":
        return ">"
    raise PcapReadError("byte-order magic PCAPNG inválido")


def _options(body: bytes, position: int, endian: str) -> dict[int, list[bytes]]:
    """Opções de um bloco; uma opção incompleta encerra a leitura."""
    found: dict[int, list[bytes]] = {}
    while position + 4 <= len(body):
        code, length = struct.unpack_from(f"{endian}HH", body, position)
        value = body[position + 4 : position + 4 + length]
        if code == 0 or len(value) < length:
            break
        found.setdefault(code, []).append(value)
        position += 4 + length + (-length % 4)
    return found


def _texts(options: dict[int, list[bytes]], code: int) -> tuple[str, ...]:
    return tuple(value.rstrip(b"\0").decode("utf-8", "replace") for value in options.get(code, ()))


def _text(options: dict[int, list[bytes]], code: int) -> str | None:
    values = _texts(options, code)
    return values[0] if values else None


class CaptureReader:
    """Itera uma captura sem carregá-la na memória.

    Os metadados (``linktype``, ``warnings``, ``metadata``) são preenchidos ao
    longo da leitura; só estão completos quando a iteração termina. O objeto é
    de passagem única.
    """

    def __init__(self, stream: BinaryIO, *, max_record: int = MAX_RECORD) -> None:
        self._stream = stream
        self._max_record = max_record
        self.warnings: list[str] = []
        self.suppressed_warnings = 0
        self.metadata = CaptureMetadata()
        self.version = (1, 0)
        self.thiszone = self.sigfigs = self.snaplen = 0
        self.linktype = LINKTYPE_ETHERNET
        first = stream.read(4)
        if len(first) < 4:
            raise PcapReadError("arquivo de captura muito pequeno")
        self.magic = struct.unpack("<I", first)[0]
        self.format = "pcapng" if self.magic == PCAPNG_SHB_MAGIC else "pcap"
        if self.format == "pcap":
            (self.magic, major, minor, self.thiszone, self.sigfigs, self.snaplen,
             self.linktype, self._endian, _) = _read_global_header(first + stream.read(20))
            self.version = (major, minor)
            self.metadata.interfaces.append(CaptureInterface(self.linktype, self.snaplen))
            self._packets = self._read_pcap()
        else:
            header = first + stream.read(4)
            if len(header) < 8:
                raise PcapReadError("arquivo PCAPNG muito pequeno")
            # Lê até a primeira interface, para que o linktype já seja conhecido.
            self._packets = self._read_pcapng(header)
            self._ahead: list[PcapPacket] = []
            for packet in self._packets:
                self._ahead.append(packet)
                break

    def __iter__(self) -> Iterator[PcapPacket]:
        if self.format == "pcapng":
            while self._ahead:
                yield self._ahead.pop()
        yield from self._packets

    def _warn(self, text: str) -> None:
        # Um arquivo corrompido pode gerar um aviso por pacote.
        if len(self.warnings) < _MAX_WARNINGS:
            self.warnings.append(text)
        else:
            self.suppressed_warnings += 1

    # -- PCAP ----------------------------------------------------------------

    def _read_pcap(self) -> Iterator[PcapPacket]:
        read, record = self._stream.read, struct.Struct(f"{self._endian}IIII")
        nanosecond = self.magic in (PCAP_MAGIC_LE_NS, PCAP_MAGIC_BE_NS)
        per_second = 1_000_000_000 if nanosecond else 1_000_000
        index = 0
        while header := read(16):
            if len(header) < 16:
                self._warn("pacote truncado no final do arquivo PCAP")
                return
            seconds, fraction, captured, original = record.unpack(header)
            if captured > self._max_record:
                self._warn(f"pacote {index} com tamanho implausível ({captured}); leitura encerrada")
                return
            if captured > self.snaplen > 0:
                self._warn(f"pacote {index} com incl_len maior que snaplen")
            if captured > original:
                self._warn(f"pacote {index} com incl_len maior que orig_len")
            if fraction >= per_second:
                self._warn(f"pacote {index} com fração de segundo inválida")
            data = read(captured)
            if len(data) < captured:
                self._warn(f"pacote {index} truncado: dados incompletos")
                return
            yield PcapPacket(
                index=index, timestamp_sec=seconds,
                timestamp_usec=fraction // 1000 if nanosecond else fraction,
                captured_len=captured, original_len=original, data=data,
                timestamp_ns=seconds * 1_000_000_000 + fraction * (1 if nanosecond else 1000))
            index += 1

    # -- PCAPNG --------------------------------------------------------------

    def _read_pcapng(self, header: bytes) -> Iterator[PcapPacket]:
        read = self._stream.read
        first_interface = 0  # identificadores recomeçam em cada seção
        endian = "<"
        self._index = 0
        while header:
            if len(header) < 8:
                self._warn("bloco PCAPNG truncado no final do arquivo")
                return
            prefix = b""
            if header[:4] == b"\x0a\x0d\x0d\x0a":
                # Nova seção: redefine a ordem de bytes e o espaço de interfaces.
                prefix = _read_exact(self._stream, 4)
                endian = _pcapng_section_endian(prefix)
                first_interface = len(self.metadata.interfaces)
            kind, total = struct.unpack(f"{endian}II", header)
            if kind == PCAPNG_SHB_MAGIC and total < 28:
                raise PcapReadError("SHB PCAPNG inválido")
            if total < 12 or total % 4 or total > self._max_record:
                raise PcapReadError("bloco PCAPNG com tamanho inválido")
            block = read(total - 8 - len(prefix))
            if len(block) < total - 8 - len(prefix):
                self._warn("bloco PCAPNG truncado no final do arquivo")
                return
            body = block[:-4]
            if struct.unpack(f"{endian}I", block[-4:])[0] != total:
                self._warn("bloco PCAPNG com tamanho final inconsistente")
            if kind in (PCAPNG_BLOCK_EPB, PCAPNG_BLOCK_PB, PCAPNG_BLOCK_SPB):
                packet = self._packet(kind, body, endian, first_interface)
                if packet is not None:
                    yield packet
            else:
                self._describe(kind, body, endian, first_interface)
            header = read(8)

    def _packet(self, kind: int, body: bytes, endian: str, base: int) -> PcapPacket | None:
        interfaces = self.metadata.interfaces
        index = self._index
        name = {PCAPNG_BLOCK_EPB: "EPB", PCAPNG_BLOCK_PB: "PB"}.get(kind, "SPB")
        if kind == PCAPNG_BLOCK_SPB:
            if len(interfaces) <= base:
                self._warn("SPB sem IDB conhecido; pacote ignorado")
                return None
            if len(body) < 4:
                self._warn("SPB PCAPNG incompleto")
                return None
            original = struct.unpack_from(f"{endian}I", body)[0]
            interface = interfaces[base]
            captured = min(original, interface.snaplen or original, len(body) - 4)
            self._index += 1
            return PcapPacket(index=index, timestamp_sec=0, timestamp_usec=0,
                              captured_len=captured, original_len=original,
                              data=body[4 : 4 + captured], interface_id=base,
                              linktype=interface.linktype)
        if len(body) < 20:
            self._warn(f"{name} PCAPNG incompleto")
            return None
        # O índice acompanha a posição no arquivo mesmo em blocos inválidos.
        self._index += 1
        number, high, low, captured, original = struct.unpack_from(f"{endian}IIIII", body)
        if kind == PCAPNG_BLOCK_PB:
            number = struct.unpack_from(f"{endian}H", body)[0]
        if 20 + captured > len(body):
            self._warn(f"{name} {index} truncado")
            return None
        if base + number >= len(interfaces):
            self._warn(f"{name} {index} referencia interface desconhecida {number}")
            return None
        interface = interfaces[base + number]
        stamp = ((high << 32 | low) * 1_000_000_000 // interface.ticks_per_second
                 + interface.offset_seconds * 1_000_000_000)
        comments: tuple[str, ...] = ()
        end = 20 + captured + (-captured % 4)
        if len(body) > end:
            comments = _texts(_options(body, end, endian), 1)
        return PcapPacket(
            index=index, timestamp_sec=stamp // 1_000_000_000,
            timestamp_usec=stamp % 1_000_000_000 // 1000, captured_len=captured,
            original_len=original, data=body[20 : 20 + captured], interface_id=base + number,
            linktype=interface.linktype, timestamp_ns=stamp, comments=comments)

    def _describe(self, kind: int, body: bytes, endian: str, base: int) -> None:
        """Blocos de metadados; um bloco inválido vira aviso, não exceção."""
        metadata = self.metadata
        try:
            if kind == PCAPNG_SHB_MAGIC:
                self.version = struct.unpack_from(f"{endian}HH", body)
                options = _options(body, 12, endian)
                metadata.sections.append({key: value for key, value in (
                    ("hardware", _text(options, 2)), ("os", _text(options, 3)),
                    ("application", _text(options, 4)), ("comments", list(_texts(options, 1))),
                ) if value})
            elif kind == PCAPNG_BLOCK_IDB:
                self._interface(body, endian)
            elif kind == PCAPNG_BLOCK_NRB:
                self._names(body, endian)
            elif kind == PCAPNG_BLOCK_ISB:
                number = struct.unpack_from(f"{endian}I", body)[0]
                if base + number >= len(metadata.interfaces):
                    self._warn(f"ISB referencia interface desconhecida {number}")
                    return
                options = _options(body, 12, endian)
                target = metadata.interfaces[base + number].statistics
                for code, name in ((4, "received"), (5, "dropped_by_interface"),
                                   (6, "accepted_by_filter"), (7, "dropped_by_os"),
                                   (8, "delivered")):
                    for value in options.get(code, ()):
                        if len(value) == 8:
                            target[name] = struct.unpack(f"{endian}Q", value)[0]
            elif kind == PCAPNG_BLOCK_DSB:
                secret, length = struct.unpack_from(f"{endian}II", body)
                if 8 + length > len(body):
                    self._warn("DSB PCAPNG incompleto")
                    return
                metadata.secrets.append((secret, body[8 : 8 + length]))
            elif kind in (PCAPNG_BLOCK_CUSTOM, PCAPNG_BLOCK_CUSTOM_NOCOPY):
                metadata.custom_blocks += 1
            else:
                metadata.unknown_blocks[kind] = metadata.unknown_blocks.get(kind, 0) + 1
        except struct.error:
            self._warn(f"bloco PCAPNG 0x{kind:08x} incompleto")

    def _interface(self, body: bytes, endian: str) -> None:
        interfaces = self.metadata.interfaces
        section = max(len(self.metadata.sections) - 1, 0)
        if len(body) < 8:
            self._warn("IDB PCAPNG incompleto; assumindo Ethernet")
            interface = CaptureInterface(LINKTYPE_ETHERNET, section=section)
        else:
            linktype, _, snaplen = struct.unpack_from(f"{endian}HHI", body)
            options = _options(body, 8, endian)
            interface = CaptureInterface(
                linktype, snaplen, section=section, name=_text(options, 2),
                description=_text(options, 3), os=_text(options, 12),
                comments=_texts(options, 1))
            resolution = options.get(9, [b""])[0]
            if len(resolution) == 1:
                exponent = resolution[0] & 0x7F
                interface.ticks_per_second = (2 if resolution[0] & 0x80 else 10) ** exponent
            offset = options.get(14, [b""])[0]
            if len(offset) == 8:
                interface.offset_seconds = struct.unpack(f"{endian}q", offset)[0]
            rule = options.get(11, [b""])[0]
            if rule[:1] == b"\0":  # 0: expressão da libpcap; 1: bytecode BPF
                interface.filter = rule[1:].decode("utf-8", "replace")
        if not interfaces:
            self.linktype, self.snaplen = interface.linktype, interface.snaplen
        interfaces.append(interface)

    def _names(self, body: bytes, endian: str) -> None:
        position = 0
        while position + 4 <= len(body):
            kind, length = struct.unpack_from(f"{endian}HH", body, position)
            value = body[position + 4 : position + 4 + length]
            if kind == 0:
                return
            size = {1: 4, 2: 16}.get(kind)
            if len(value) < length:
                self._warn("NRB PCAPNG incompleto")
                return
            if size and length > size:
                names = self.metadata.names.setdefault(str(ip_address(value[:size])), [])
                for name in value[size:].split(b"\0"):
                    text = name.decode("utf-8", "replace")
                    if text and text not in names:
                        names.append(text)
            position += 4 + length + (-length % 4)

    def load(self) -> PcapFile:
        """Lê o restante e devolve a captura completa."""
        packets = tuple(self)
        warnings = list(self.warnings)
        if self.suppressed_warnings:
            warnings.append(f"mais {self.suppressed_warnings} avisos omitidos")
        return PcapFile(
            magic=self.magic, version_major=self.version[0], version_minor=self.version[1],
            thiszone=self.thiszone, sigfigs=self.sigfigs,
            snaplen=self.snaplen if self.format == "pcap" else 0, linktype=self.linktype,
            packets=packets, format=self.format, warnings=tuple(warnings),
            metadata=self.metadata)


def read_pcap(file_path: str) -> PcapFile:
    """Lê um arquivo PCAP por streaming de registros (sem carregar tudo em um blob)."""
    with open(file_path, "rb") as file_handle:
        return parse_pcap_stream(file_handle)


def read_capture(file_path: str) -> PcapFile:
    """Lê PCAP ou PCAPNG inteiro; para arquivos grandes use ``CaptureReader``."""
    with open(file_path, "rb") as file_handle:
        return CaptureReader(file_handle).load()


def parse_pcap_stream(stream: BinaryIO) -> PcapFile:
    """Parseia PCAP a partir de stream."""
    return _expect(CaptureReader(stream), "pcap")


def parse_pcapng_stream(stream: BinaryIO) -> PcapFile:
    """Parseia PCAPNG a partir de stream."""
    return _expect(CaptureReader(stream), "pcapng")


def _expect(reader: CaptureReader, expected: str) -> PcapFile:
    if reader.format != expected:
        raise PcapReadError(f"o arquivo é {reader.format}, não {expected}")
    return reader.load()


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
