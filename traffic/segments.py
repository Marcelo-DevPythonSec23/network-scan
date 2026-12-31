"""Extração de segmentos TCP a partir de pacotes capturados.

Cobre o caminho enlace -> IPv4/IPv6 -> TCP, incluindo VLAN, cabeçalhos de
extensão IPv6 e remontagem de fragmentos IP. O comprimento *no fio* (declarado
pelo IP) é mantido separado do comprimento *capturado*: em capturas com snaplen
os bytes ausentes ocupam espaço de sequência, mas nunca são inventados.
"""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass, field
from typing import Iterable, Iterator

from traffic.decoders import locate_network_layer
from traffic.pcap import PcapPacket, packet_linktype

FIN, SYN, RST, PSH, ACK, URG = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20

_IPV6_OPTIONS = frozenset({0, 43, 60})
_NATIVE_BATCH = 2048


class TcpSegment:
    """Segmento TCP com proveniência do pacote de origem."""

    __slots__ = (
        "packet_index", "timestamp", "src_ip", "src_port", "dst_ip", "dst_port",
        "seq", "ack", "flags", "window", "options", "payload", "wire_len",
        "fragment_packets",
    )

    def __init__(
        self, packet_index: int, timestamp: float, src_ip: str, src_port: int,
        dst_ip: str, dst_port: int, seq: int, ack: int, flags: int, window: int,
        options: bytes, payload: bytes, wire_len: int,
        fragment_packets: tuple[int, ...] = (),
    ) -> None:
        self.packet_index = packet_index
        self.timestamp = timestamp
        self.src_ip = src_ip
        self.src_port = src_port
        self.dst_ip = dst_ip
        self.dst_port = dst_port
        self.seq = seq
        self.ack = ack
        self.flags = flags
        self.window = window
        self.options = options
        self.payload = payload
        self.wire_len = wire_len
        self.fragment_packets = fragment_packets

    def as_tuple(self) -> tuple:
        return tuple(getattr(self, name) for name in self.__slots__)


@dataclass(frozen=True)
class TcpOptions:
    mss: int | None = None
    window_scale: int | None = None
    sack_permitted: bool = False
    sack_blocks: tuple[tuple[int, int], ...] = ()
    timestamp: tuple[int, int] | None = None
    malformed: bool = False


def parse_tcp_options(raw: bytes) -> TcpOptions:
    """Decodifica MSS, window scale, SACK e timestamps."""
    mss = window_scale = timestamp = None
    sack_permitted = malformed = False
    sack_blocks: tuple[tuple[int, int], ...] = ()
    position = 0
    while position < len(raw):
        kind = raw[position]
        if kind == 0:
            break
        if kind == 1:
            position += 1
            continue
        length = raw[position + 1] if position + 1 < len(raw) else 0
        if length < 2 or position + length > len(raw):
            malformed = True
            break
        value = raw[position + 2 : position + length]
        if kind == 2 and length == 4:
            mss = (value[0] << 8) | value[1]
        elif kind == 3 and length == 3:
            window_scale = min(value[0], 14)  # RFC 7323: valores maiores valem 14
        elif kind == 4 and length == 2:
            sack_permitted = True
        elif kind == 5 and length % 8 == 2:
            sack_blocks = tuple(struct.iter_unpack(">II", value))
        elif kind == 8 and length == 10:
            timestamp = struct.unpack(">II", value)
        elif kind in (2, 3, 4, 5, 8):
            malformed = True
        position += length
    return TcpOptions(mss, window_scale, sack_permitted, sack_blocks, timestamp, malformed)


@dataclass
class ExtractionStats:
    """O que ficou fora da remontagem, para que nada seja omitido em silêncio."""

    packets: int = 0
    tcp_segments: int = 0
    malformed: int = 0
    checksum_failures: list[int] = field(default_factory=list)
    fragments: int = 0
    datagrams_reassembled: int = 0
    datagrams_incomplete: int = 0
    fragment_overlaps: int = 0
    native_packets: int = 0

    def to_dict(self) -> dict:
        return {
            "packets": self.packets,
            "tcp_segments": self.tcp_segments,
            "malformed_packets": self.malformed,
            "checksum_failures": list(self.checksum_failures),
            "ip_fragments": self.fragments,
            "ip_datagrams_reassembled": self.datagrams_reassembled,
            "ip_datagrams_incomplete": self.datagrams_incomplete,
            "ip_fragment_overlaps": self.fragment_overlaps,
            "native_packets": self.native_packets,
        }


class _Datagram:
    __slots__ = ("first_seen", "pieces", "total", "packets", "held")

    def __init__(self, first_seen: float) -> None:
        self.first_seen = first_seen
        self.pieces: dict[int, bytes] = {}
        self.total: int | None = None
        self.packets: list[int] = []
        self.held = 0


class IpDefragmenter:
    """Remonta fragmentos IPv4/IPv6 com limites de tempo e memória.

    Sobreposições preservam os bytes recebidos primeiro e são contabilizadas.
    """

    def __init__(self, stats: ExtractionStats, *, timeout: float = 30.0,
                 max_datagrams: int = 4096) -> None:
        self._stats = stats
        self._timeout = timeout
        self._max_datagrams = max_datagrams
        self._pending: dict[tuple, _Datagram] = {}

    def add(self, key: tuple, offset: int, more: bool, data: bytes,
            packet_index: int, timestamp: float) -> tuple[bytes, tuple[int, ...]] | None:
        self._stats.fragments += 1
        entry = self._pending.get(key)
        if entry is not None and timestamp - entry.first_seen > self._timeout:
            self._drop(key)
            entry = None
        if entry is None:
            if len(self._pending) >= self._max_datagrams:
                self._drop(next(iter(self._pending)))
            entry = self._pending[key] = _Datagram(timestamp)
        entry.packets.append(packet_index)
        end = offset + len(data)
        if not more:
            entry.total = end if entry.total is None else entry.total
        known = entry.pieces.get(offset)
        if known is None or len(known) < len(data):
            if known is not None:
                self._stats.fragment_overlaps += 1
                data = known + data[len(known):]
                entry.held -= len(known)
            entry.pieces[offset] = data
            entry.held += len(data)
        elif known[: len(data)] != data:
            self._stats.fragment_overlaps += 1
        # Só há trabalho de montagem quando os bytes retidos podem bastar.
        if entry.total is None or entry.held < entry.total:
            return None
        output = bytearray()
        for start in sorted(entry.pieces):
            piece = entry.pieces[start]
            if start > len(output):
                return None
            if start < len(output):
                self._stats.fragment_overlaps += 1
            output += piece[len(output) - start:]
        if len(output) < entry.total:
            return None
        del self._pending[key]
        self._stats.datagrams_reassembled += 1
        return bytes(output[: entry.total]), tuple(entry.packets)

    def _drop(self, key: tuple) -> None:
        del self._pending[key]
        self._stats.datagrams_incomplete += 1

    def finish(self) -> None:
        self._stats.datagrams_incomplete += len(self._pending)
        self._pending.clear()


def _checksum_ok(src: bytes, dst: bytes, segment: bytes) -> bool:
    if len(src) == 4:
        pseudo = src + dst + struct.pack(">HH", 6, len(segment))
    else:
        pseudo = src + dst + struct.pack(">II", len(segment), 6)
    data = pseudo + segment + (b"\0" if len(segment) % 2 else b"")
    # 2**16 ≡ 1 (mod 65535): o resto equivale à soma em complemento de um.
    return int.from_bytes(data, "big") % 0xFFFF == 0


def _build_segment(
    index: int, timestamp: float, src: bytes, dst: bytes, body: bytes, wire_len: int,
    fragments: tuple[int, ...], stats: ExtractionStats, verify_checksum: bool,
) -> TcpSegment | None:
    if len(body) < 20:
        stats.malformed += 1
        return None
    src_port, dst_port, seq, ack, offset_byte, flags, window = struct.unpack_from(
        ">HHIIBBH", body, 0
    )
    header = (offset_byte >> 4) * 4
    if header < 20 or header > wire_len or header > len(body):
        stats.malformed += 1
        return None
    # Segmento truncado pelo snaplen não é verificável: não conta como falha.
    if verify_checksum and len(body) == wire_len and not _checksum_ok(src, dst, body):
        stats.checksum_failures.append(index)
        return None
    family = socket.AF_INET if len(src) == 4 else socket.AF_INET6
    stats.tcp_segments += 1
    return TcpSegment(
        index, timestamp, socket.inet_ntop(family, src), src_port,
        socket.inet_ntop(family, dst), dst_port, seq, ack, flags, window,
        body[20:header], body[header:], wire_len - header, fragments,
    )


def extract_segment(
    packet: PcapPacket, linktype: int, defragmenter: IpDefragmenter,
    stats: ExtractionStats, verify_checksum: bool,
) -> TcpSegment | None:
    data = packet.data
    located = locate_network_layer(data, packet_linktype(packet, linktype))
    if located is None:
        return None
    ethertype, base = located
    size = len(data)
    fragment: tuple[tuple, int, bool] | None = None

    if ethertype == 0x0800:
        if size < base + 20 or data[base] >> 4 != 4:
            stats.malformed += 1
            return None
        header = (data[base] & 0x0F) * 4
        total, ident, frag = struct.unpack_from(">HHH", data, base + 2)
        protocol = data[base + 9]
        if protocol != 6:
            return None
        if header < 20 or size < base + header or 0 < total < header:
            stats.malformed += 1
            return None
        src, dst = data[base + 12 : base + 16], data[base + 16 : base + 20]
        start = base + header
        # total_length zero: offload TSO; o tamanho original do quadro é o limite.
        end = base + total if total else max(packet.original_len, size)
        if frag & 0x3FFF:
            fragment = ((src, dst, ident), (frag & 0x1FFF) * 8, bool(frag & 0x2000))
    elif ethertype == 0x86DD:
        if size < base + 40 or data[base] >> 4 != 6:
            stats.malformed += 1
            return None
        payload_len = (data[base + 4] << 8) | data[base + 5]
        protocol = data[base + 6]
        src, dst = data[base + 8 : base + 24], data[base + 24 : base + 40]
        start = base + 40
        end = start + payload_len if payload_len else max(packet.original_len, size)
        while protocol in _IPV6_OPTIONS or protocol in (44, 51):
            if size < start + 8:
                stats.malformed += 1
                return None
            following = data[start]
            if protocol == 44:
                if following != 6:
                    return None
                field_value, ident = struct.unpack_from(">HI", data, start + 2)
                start += 8
                if field_value & 0xFFF9:
                    fragment = ((src, dst, ident), field_value & 0xFFF8, bool(field_value & 1))
                protocol = following
                break
            start += (data[start + 1] + 2) * 4 if protocol == 51 else (data[start + 1] + 1) * 8
            protocol = following
        if protocol != 6:
            return None
        if start > end:
            stats.malformed += 1
            return None
    else:
        return None

    body = data[start:end]
    wire_len = end - start
    fragments: tuple[int, ...] = ()
    if fragment is not None:
        if len(body) < wire_len:
            # Fragmento cortado pelo snaplen: não há como remontar o datagrama.
            stats.fragments += 1
            stats.malformed += 1
            return None
        key, offset, more = fragment
        complete = defragmenter.add(key, offset, more, body, packet.index, packet.timestamp)
        if complete is None:
            return None
        body, fragments = complete
        wire_len = len(body)
    return _build_segment(
        packet.index, packet.timestamp, src, dst, body, wire_len, fragments,
        stats, verify_checksum,
    )


def iter_tcp_segments(
    packets: Iterable[PcapPacket], *, linktype: int = 1,
    stats: ExtractionStats | None = None, verify_checksum: bool = False,
    use_native: bool | None = None,
) -> Iterator[TcpSegment]:
    """Produz os segmentos TCP na ordem de captura.

    ``use_native``: ``None`` usa o lote em C quando compilado; ``False`` força
    Python; ``True`` exige o componente nativo. O C só trata o caso comum
    (Ethernet/IPv4 sem VLAN nem fragmentação); os demais voltam ao Python.
    """
    from traffic import native_fast

    stats = ExtractionStats() if stats is None else stats
    defragmenter = IpDefragmenter(stats)
    native = False
    if use_native is not False and not verify_checksum:
        native = native_fast.batch_available()
    if use_native and not native:
        raise RuntimeError(
            "parser nativo indisponível: compile com 'make -C native' "
            "(não é usado com verificação de checksum)"
        )
    if not native:
        for packet in packets:
            stats.packets += 1
            segment = extract_segment(packet, linktype, defragmenter, stats, verify_checksum)
            if segment is not None:
                yield segment
        defragmenter.finish()
        return

    addresses: dict[int, str] = {}
    source = iter(packets)
    while True:
        batch = [packet for _, packet in zip(range(_NATIVE_BATCH), source)]
        if not batch:
            break
        stats.packets += len(batch)
        ethernet = [packet_linktype(packet, linktype) == 1 for packet in batch]
        rows = native_fast.parse_tcp_batch([packet.data for packet in batch])
        for packet, is_ethernet, row in zip(batch, ethernet, rows):
            status = row[0] if is_ethernet else native_fast.STATUS_FALLBACK
            if status == native_fast.STATUS_NOT_TCP:
                stats.native_packets += 1
                continue
            if status == native_fast.STATUS_FALLBACK:
                segment = extract_segment(packet, linktype, defragmenter, stats, False)
                if segment is not None:
                    yield segment
                continue
            (_, src, dst, ports, seq, ack, flags, window,
             options_at, payload_at, payload_captured, payload_wire) = row
            src_ip = addresses.get(src)
            if src_ip is None:
                src_ip = addresses[src] = socket.inet_ntoa(src.to_bytes(4, "big"))
            dst_ip = addresses.get(dst)
            if dst_ip is None:
                dst_ip = addresses[dst] = socket.inet_ntoa(dst.to_bytes(4, "big"))
            data = packet.data
            stats.native_packets += 1
            stats.tcp_segments += 1
            yield TcpSegment(
                packet.index, packet.timestamp, src_ip, ports >> 16, dst_ip, ports & 0xFFFF,
                seq, ack, flags, window, data[options_at:payload_at],
                data[payload_at : payload_at + payload_captured], payload_wire,
            )
    defragmenter.finish()
