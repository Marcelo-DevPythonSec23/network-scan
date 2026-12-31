"""Remontagem de streams TCP a partir de captura passiva.

Princípios:

* Nenhum byte é inventado: lacunas são descritas, nunca preenchidas.
* Sobreposições divergentes são resolvidas por política explícita e as duas
  versões ficam registradas, porque pilhas TCP reais divergem nesse caso.
* Cada trecho aponta para pacote, sequência, instante e posição de origem.
* Uma lacuna que o receptor confirmou (ACK/SACK) indica perda *da captura*; as
  demais não permitem concluir onde o segmento se perdeu.

Sequências de 32 bits são projetadas em inteiros absolutos por direção, o que
torna o wraparound e streams maiores que 4 GiB casos comuns.

A classificação de eventos segue as definições publicadas no manual do
Wireshark ("TCP Analysis"); a implementação é própria.
"""

from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass, field
from typing import Iterable, Literal

from traffic.pcap import PcapPacket
from traffic.segments import (
    ACK, FIN, RST, SYN, ExtractionStats, TcpSegment, iter_tcp_segments, parse_tcp_options,
)

OverlapPolicy = Literal["first", "last"]

_MOD = 1 << 32
_HALF = 1 << 31
_REORDER_SECONDS = 0.003  # usado enquanto o RTT do handshake é desconhecido
_FAST_RETRANSMIT_SECONDS = 0.020
_PREVIEW = 32

CLIENT_TO_SERVER = "client_to_server"
SERVER_TO_CLIENT = "server_to_client"


class _Chunk:
    """Bytes contíguos vindos de um único segmento."""

    __slots__ = ("start", "data", "segment", "segment_offset", "state")

    def __init__(self, start: int, data: bytes, segment: TcpSegment,
                 segment_offset: int, state: str) -> None:
        self.start = start
        self.data = data
        self.segment = segment
        self.segment_offset = segment_offset
        self.state = state

    @property
    def end(self) -> int:
        return self.start + len(self.data)

    def cut(self, start: int, end: int) -> "_Chunk":
        low = start - self.start
        return _Chunk(start, self.data[low : end - self.start], self.segment,
                      self.segment_offset + low, self.state)


class _ChunkStore:
    """Trechos ordenados e sem sobreposição no espaço de sequência absoluto."""

    def __init__(self, policy: OverlapPolicy) -> None:
        self.policy = policy
        self.chunks: list[_Chunk] = []
        self._starts: list[int] = []

    def covers(self, start: int, end: int) -> bool:
        """Se todos os bytes de ``[start, end)`` já foram capturados."""
        index = max(bisect_right(self._starts, start) - 1, 0)
        while index < len(self.chunks) and self.chunks[index].start <= start < end:
            start = max(start, self.chunks[index].end)
            index += 1
        return start >= end

    def insert(self, new: _Chunk) -> tuple[int, list[tuple[int, int]], list[dict]]:
        """Insere e devolve ``(bytes novos, faixas repetidas, conflitos)``."""
        chunks = self.chunks
        if not chunks or new.start >= chunks[-1].end:
            chunks.append(new)
            self._starts.append(new.start)
            return len(new.data), [], []

        first = max(bisect_right(self._starts, new.start) - 1, 0)
        if chunks[first].end <= new.start:
            first += 1
        last = first
        rebuilt: list[_Chunk] = []
        repeated: list[tuple[int, int]] = []
        conflicts: list[dict] = []
        added = 0
        position = new.start
        end = new.end
        while last < len(chunks) and chunks[last].start < end:
            old = chunks[last]
            last += 1
            if position < old.start:
                rebuilt.append(new.cut(position, old.start))
                added += old.start - position
                position = old.start
            stop = min(end, old.end)
            incoming = new.cut(position, stop)
            existing = old.cut(position, stop)
            if incoming.data == existing.data:
                repeated.append((position, stop))
                rebuilt.append(old)
            else:
                keep_new = self.policy == "last"
                kept, discarded = (incoming, existing) if keep_new else (existing, incoming)
                conflicts.append({"start": position, "end": stop,
                                  "kept": kept, "discarded": discarded})
                if keep_new:
                    if old.start < position:
                        rebuilt.append(old.cut(old.start, position))
                    rebuilt.append(incoming)
                    if stop < old.end:
                        rebuilt.append(old.cut(stop, old.end))
                else:
                    rebuilt.append(old)
            position = stop
        if position < end:
            rebuilt.append(new.cut(position, end))
            added += end - position
        chunks[first:last] = rebuilt
        self._starts[first:last] = [chunk.start for chunk in rebuilt]
        return added, repeated, conflicts


def _merge_ranges(ranges: Iterable[tuple[int, int]]) -> list[tuple[int, int]]:
    """Une faixas sobrepostas ou adjacentes, em ordem crescente."""
    merged: list[tuple[int, int]] = []
    for low, high in sorted(ranges):
        if merged and low <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(high, merged[-1][1]))
        else:
            merged.append((low, high))
    return merged


def _overlapping(ranges: list[tuple[int, int]], start: int, end: int) -> list[tuple[int, int]]:
    """Faixas de uma lista já unida que tocam ``[start, end)``."""
    index = max(bisect_right(ranges, (start, end)) - 1, 0)
    found = []
    while index < len(ranges) and ranges[index][0] < end:
        if ranges[index][1] > start:
            found.append(ranges[index])
        index += 1
    return found


@dataclass(frozen=True)
class StreamChunk:
    """Trecho reconstruído com proveniência completa."""

    offset: int
    seq: int
    data: bytes
    packet_index: int
    timestamp: float
    segment_offset: int
    state: str  # in_order | out_of_order | retransmission
    fragment_packets: tuple[int, ...] = ()

    @property
    def length(self) -> int:
        return len(self.data)


@dataclass(frozen=True)
class StreamGap:
    """Faixa ausente. ``cause`` descreve a evidência, não uma certeza."""

    offset: int
    length: int
    seq: int
    cause: str  # snaplen_truncated | acked_not_captured | not_observed

    def to_dict(self) -> dict:
        return {"offset": self.offset, "length": self.length, "seq": self.seq,
                "cause": self.cause}


class _Direction:
    """Estado de um sentido da conexão."""

    def __init__(self, src: tuple[str, int], dst: tuple[str, int],
                 policy: OverlapPolicy) -> None:
        self.src = src
        self.dst = dst
        self.store = _ChunkStore(policy)
        self.reference: int | None = None
        self.isn: int | None = None
        self.fin: int | None = None  # posição de sequência ocupada pelo FIN
        self.first_seq: int | None = None  # primeira posição observada, sem dados
        self.next_seq: int | None = None
        self.next_seq_time = 0.0
        self.last_ack: int | None = None  # maior ACK enviado, no espaço do par
        self.last_ack_time = 0.0
        self.unseen_ack: int | None = None
        self.window: int | None = None
        self.window_edge: int | None = None  # borda direita anunciada ao par
        self.window_scale: int | None = None
        self.mss: int | None = None
        self.sack_permitted = False
        self.sacked: set[tuple[int, int]] = set()
        self.truncated: list[tuple[int, int]] = []
        self.duplicate_acks = 0
        self.keep_alive = False
        self.packets = 0
        self.repeated: list[dict] = []
        self.conflicts: list[dict] = []
        self.partial_overlaps = 0

    def absolute(self, value: int) -> int:
        """Projeta uma sequência de 32 bits no valor absoluto mais próximo."""
        if self.reference is None:
            self.reference = value + _MOD
        return self.reference + ((value - self.reference + _HALF) % _MOD) - _HALF


@dataclass
class DirectionResult:
    """Resultado imutável, na prática, de um sentido da conexão."""

    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    packet_count: int
    chunks: list[StreamChunk]
    gaps: list[StreamGap]
    retransmitted_ranges: list[dict]
    conflicts: list[dict]
    partial_overlaps: int
    start_known: bool
    end_known: bool
    base_seq: int | None
    data_after_fin: bool
    mss: int | None
    window_scale: int | None
    sack_permitted: bool

    @property
    def data(self) -> bytes:
        """Bytes capturados em ordem; lacunas não ocupam espaço (ver ``gaps``)."""
        return b"".join(chunk.data for chunk in self.chunks)

    @property
    def captured_bytes(self) -> int:
        return sum(chunk.length for chunk in self.chunks)

    @property
    def missing_bytes(self) -> int:
        return sum(gap.length for gap in self.gaps)

    @property
    def complete(self) -> bool:
        return self.start_known and self.end_known and not self.gaps

    def confidence(self) -> tuple[str, list[str]]:
        reasons = []
        if self.gaps:
            reasons.append(f"{self.missing_bytes} bytes ausentes em {len(self.gaps)} lacuna(s)")
        if self.conflicts:
            reasons.append(f"{len(self.conflicts)} sobreposição(ões) com conteúdo divergente")
        if self.data_after_fin:
            reasons.append("dados além da posição do FIN")
        if reasons:
            return "low", reasons
        if not self.start_known:
            reasons.append("início da conexão não capturado")
        if not self.end_known:
            reasons.append("encerramento (FIN) não capturado")
        return ("medium" if reasons else "high"), reasons

    def to_dict(self, *, include_data: bool = False) -> dict:
        confidence, reasons = self.confidence()
        segments = []
        gaps = {gap.offset + gap.length: gap.length for gap in self.gaps}
        for chunk in self.chunks:
            segments.append({
                "packet_index": chunk.packet_index,
                "timestamp": chunk.timestamp,
                "src_ip": self.src_ip,
                "src_port": self.src_port,
                "dst_ip": self.dst_ip,
                "dst_port": self.dst_port,
                "seq": chunk.seq,
                "payload_len": chunk.length,
                "gap_before": gaps.get(chunk.offset, 0),
                "overlap_before": chunk.segment_offset,
                "stream_offset": chunk.offset,
                "segment_offset": chunk.segment_offset,
                "state": chunk.state,
                "fragment_packets": list(chunk.fragment_packets),
            })
        preview = b""
        for chunk in self.chunks:
            preview += chunk.data[: 256 - len(preview)]
            if len(preview) >= 256:
                break
        result = {
            "segments": segments,
            "payload_len": self.captured_bytes,
            "bytes_hex_preview": preview.hex(),
            "text_preview": preview.decode("latin-1"),
            "gaps": len(self.gaps),
            "overlaps": self.partial_overlaps + len(self.conflicts),
            "missing_bytes": self.missing_bytes,
            "gap_ranges": [gap.to_dict() for gap in self.gaps],
            "retransmitted_ranges": self.retransmitted_ranges,
            "overlap_conflicts": self.conflicts,
            "start_known": self.start_known,
            "end_known": self.end_known,
            "complete": self.complete,
            "confidence": confidence,
            "confidence_reasons": reasons,
            "base_seq": self.base_seq,
            "packet_count": self.packet_count,
            "mss": self.mss,
            "window_scale": self.window_scale,
            "sack_permitted": self.sack_permitted,
        }
        if include_data:
            result["data_hex"] = self.data.hex()
        return result


@dataclass
class TcpStream:
    """Uma conexão TCP; reutilizar a 4-tupla produz streams distintos."""

    stream_id: int
    session: int
    client: tuple[str, int]
    server: tuple[str, int]
    role_source: str  # handshake | port_heuristic | first_packet
    state: str
    handshake: dict
    termination: dict
    first_seen: float
    last_seen: float
    packet_indexes: list[int]
    events: list[dict]
    directions: dict[str, DirectionResult] = field(default_factory=dict)
    # capture_end | finished | idle | memory_limit: por que o stream foi concluído.
    closed_by: str = "capture_end"

    @property
    def endpoints(self) -> tuple[tuple[str, int], tuple[str, int]]:
        """Extremos em ordem canônica, a mesma usada por ``traffic.flows``."""
        first, second = sorted((self.client, self.server))
        return first, second

    @property
    def key(self) -> str:
        a, b = self.endpoints
        return f"tcp:{a[0]}:{a[1]}->{b[0]}:{b[1]}"

    @property
    def complete(self) -> bool:
        return all(direction.complete for direction in self.directions.values())

    def event_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for event in self.events:
            counts[event["kind"]] = counts.get(event["kind"], 0) + 1
        return dict(sorted(counts.items()))

    def conversation(self) -> list[tuple[str, StreamChunk | StreamGap]]:
        """Trechos e lacunas dos dois sentidos na ordem de entrega à aplicação.

        Um trecho só é entregável depois de tudo que o antecede no stream, por
        isso a posição é o maior pacote visto até ali naquele sentido.
        """
        entries: list[tuple[int, int, int, str, StreamChunk | StreamGap]] = []
        for rank, (name, direction) in enumerate(self.directions.items()):
            delivered = -1
            items: list[StreamChunk | StreamGap] = [*direction.chunks, *direction.gaps]
            for item in sorted(items, key=lambda value: value.offset):
                if isinstance(item, StreamChunk):
                    delivered = max(delivered, item.packet_index)
                entries.append((delivered, rank, item.offset, name, item))
        entries.sort(key=lambda entry: entry[:3])
        return [(name, item) for _, _, _, name, item in entries]

    def to_dict(self, *, include_data: bool = False) -> dict:
        a, b = self.endpoints
        a_is_client = a == self.client
        names = (CLIENT_TO_SERVER, SERVER_TO_CLIENT)
        a_name, b_name = names if a_is_client else names[::-1]
        return {
            "key": self.key,
            "protocol": "tcp",
            "stream_id": self.stream_id,
            "session": self.session,
            "src_ip": a[0],
            "src_port": a[1],
            "dst_ip": b[0],
            "dst_port": b[1],
            "client": f"{self.client[0]}:{self.client[1]}",
            "server": f"{self.server[0]}:{self.server[1]}",
            "role_source": self.role_source,
            "client_direction": "a_to_b" if a_is_client else "b_to_a",
            "state": self.state,
            "complete": self.complete,
            "closed_by": self.closed_by,
            "handshake": self.handshake,
            "termination": self.termination,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "directions": {
                "a_to_b": self.directions[a_name].to_dict(include_data=include_data),
                "b_to_a": self.directions[b_name].to_dict(include_data=include_data),
            },
            "event_counts": self.event_counts(),
            "events": self.events,
            "packet_indexes": self.packet_indexes,
        }


@dataclass
class ReassemblyResult:
    streams: list[TcpStream]
    stats: ExtractionStats


class _Session:
    """Máquina de estados passiva de uma conexão."""

    def __init__(self, segment: TcpSegment, session: int, policy: OverlapPolicy,
                 number: int = 0) -> None:
        self.number = number
        self.buffered = 0
        source = (segment.src_ip, segment.src_port)
        target = (segment.dst_ip, segment.dst_port)
        self.session = session
        self.sides = {source: _Direction(source, target, policy)}
        # Um extremo pode falar consigo mesmo (mesmo IP e porta): um só sentido.
        self.sides.setdefault(target, _Direction(target, source, policy))
        self.initiator = source
        self.syn_from: tuple[str, int] | None = None
        self.synack_from: tuple[str, int] | None = None
        self.syn_packet: int | None = None
        self.synack_packet: int | None = None
        self.handshake_resends = 0
        self.ack_packet: int | None = None
        self.syn_time = 0.0
        self.rtt: float | None = None
        self.first_seen = self.last_seen = segment.timestamp
        self.packets: list[int] = []
        self.events: list[dict] = []
        self.fins: list[dict] = []
        self.resets: list[dict] = []

    # -- separação de sessões ------------------------------------------------

    def accepts(self, segment: TcpSegment) -> bool:
        """``False`` quando o SYN inicia outra conexão na mesma 4-tupla."""
        if not segment.flags & SYN or segment.flags & RST:
            return True
        sender = self.sides[(segment.src_ip, segment.src_port)]
        peer = self.sides[(segment.dst_ip, segment.dst_port)]
        if sender.isn is not None:
            return sender.isn % _MOD == segment.seq
        if peer.isn is not None:
            if segment.flags & ACK:
                return segment.ack == (peer.isn + 1) % _MOD
            # SYN depois do SYN-ACK (captura fora de ordem) ou abertura simultânea.
            if peer.last_ack is not None:
                return peer.last_ack % _MOD == (segment.seq + 1) % _MOD
            return not peer.store.chunks and not self.fins and not self.resets
        # Sessão vista só pelo meio: aceita se o SYN precede imediatamente os dados.
        first = sender.store.chunks[0].start if sender.store.chunks else sender.next_seq
        return first is not None and first % _MOD == (segment.seq + 1) % _MOD

    # -- processamento -------------------------------------------------------

    def _event(self, kind: str, segment: TcpSegment, **detail: object) -> None:
        self.events.append({
            "kind": kind, "packet_index": segment.packet_index,
            "timestamp": segment.timestamp,
            "src": f"{segment.src_ip}:{segment.src_port}", "seq": segment.seq, **detail,
        })

    def process(self, segment: TcpSegment) -> None:
        sender = self.sides[(segment.src_ip, segment.src_port)]
        peer = self.sides[(segment.dst_ip, segment.dst_port)]
        flags = segment.flags
        self.packets.append(segment.packet_index)
        self.buffered += len(segment.payload)
        self.first_seen = min(self.first_seen, segment.timestamp)
        self.last_seen = max(self.last_seen, segment.timestamp)
        sender.packets += 1

        if flags & RST:
            # RST não transporta dados do stream, ainda que tenha diagnóstico.
            self.resets.append({"packet_index": segment.packet_index,
                                "src": f"{segment.src_ip}:{segment.src_port}",
                                "payload_len": segment.wire_len})
            return

        options = parse_tcp_options(segment.options) if segment.options else None
        syn, fin = bool(flags & SYN), bool(flags & FIN)
        seq = sender.absolute(segment.seq)
        start = seq + syn
        data_end = start + segment.wire_len
        end = data_end + fin
        ack = peer.absolute(segment.ack) if flags & ACK else None

        repeated_syn = syn and sender.isn is not None
        self.handshake_resends += repeated_syn
        if syn:
            self._process_syn(segment, sender, seq, options)
        elif (ack is not None and self.ack_packet is None and self.synack_packet is not None
              and sender.src != self.synack_from and peer.isn is not None
              and ack >= peer.isn + 1):
            self.ack_packet = segment.packet_index
            if self.syn_packet is not None:
                self.rtt = max(0.0, segment.timestamp - self.syn_time)

        scale = self._scale(sender, syn)
        window = segment.window << (scale or 0)
        keep_alive = self._classify(segment, sender, peer, seq, end, ack, options,
                                    repeated_syn)

        if segment.wire_len and not keep_alive:
            self._store(segment, sender, start, data_end)
        if fin:
            if sender.fin is None:
                sender.fin = data_end
                self.fins.append({"packet_index": segment.packet_index,
                                  "src": f"{segment.src_ip}:{segment.src_port}"})
            elif sender.fin != data_end:
                self._event("fin_mismatch", segment, first_fin_seq=sender.fin % _MOD)

        if sender.first_seq is None:
            sender.first_seq = start
        if sender.next_seq is None or end > sender.next_seq:
            sender.next_seq = end
            sender.next_seq_time = segment.timestamp
            sender.reference = end
        if ack is not None:
            if sender.last_ack is None or ack >= sender.last_ack:
                sender.last_ack = ack
                sender.last_ack_time = segment.timestamp
            if scale is not None:
                edge = ack + window
                sender.window_edge = max(sender.window_edge or edge, edge)
            if options is not None:
                for left, right in options.sack_blocks:
                    low, high = peer.absolute(left), peer.absolute(right)
                    if high <= ack:
                        self._event("duplicate_sack", segment, left=left, right=right)
                    elif low < high:
                        sender.sacked.add((low, high))
        # Um ACK antigo entregue fora de ordem não atualiza a janela conhecida.
        if ack is None or ack == sender.last_ack:
            sender.window = segment.window
        sender.keep_alive = keep_alive

    def _process_syn(self, segment: TcpSegment, sender: _Direction, seq: int, options) -> None:
        if sender.isn is None:
            sender.isn = seq
            if options is not None:
                sender.mss = options.mss
                sender.window_scale = options.window_scale
                sender.sack_permitted = options.sack_permitted
        if segment.flags & ACK:
            if self.synack_packet is None:
                self.synack_packet = segment.packet_index
                self.synack_from = sender.src
        else:
            if self.syn_packet is None:
                self.syn_packet = segment.packet_index
                self.syn_from = sender.src
            if self.ack_packet is None:
                # Conta do último SYN: incluir os perdidos somaria o timeout de reenvio.
                self.syn_time = segment.timestamp

    def _scale(self, sender: _Direction, syn: bool) -> int | None:
        """Escala da janela; ``None`` quando o handshake não permite sabê-la."""
        if syn:
            return 0  # RFC 7323: a janela em SYN nunca é escalada
        scales = []
        for side in self.sides.values():
            if side.isn is None:
                return None
            scales.append(side.window_scale)
        return 0 if None in scales else sender.window_scale

    def _classify(self, segment: TcpSegment, sender: _Direction, peer: _Direction,
                  seq: int, end: int, ack: int | None, options,
                  repeated_syn: bool) -> bool:
        """Registra eventos do segmento; devolve ``True`` para keep-alive."""
        control = segment.flags & (SYN | FIN)
        size = segment.wire_len
        expected = sender.next_seq
        keep_alive = False

        if expected is not None:
            if size <= 1 and not control and seq == expected - 1:
                keep_alive = True
                self._event("keep_alive", segment)
            elif seq > expected:
                self._event("previous_segment_not_captured", segment, missing=seq - expected)
            elif size == 1 and seq == expected and peer.window == 0:
                self._event("zero_window_probe", segment)
            elif end > seq and seq < expected:
                self._classify_resend(segment, sender, peer, seq, end, size, repeated_syn)

        if size and peer.window_edge is not None and not keep_alive:
            data_end = seq + bool(segment.flags & SYN) + size
            if data_end == peer.window_edge:
                self._event("window_full", segment)
            elif data_end > peer.window_edge:
                self._event("out_of_window", segment, excess=data_end - peer.window_edge)

        if ack is None:
            return keep_alive
        if segment.window == 0 and not control:
            self._event("zero_window", segment)
        repeated_ack = (size == 0 and not control and ack == sender.last_ack
                        and seq == expected and segment.window != 0)
        if repeated_ack and segment.window != sender.window:
            self._event("window_update", segment, window=segment.window)
        elif repeated_ack and peer.keep_alive:
            self._event("keep_alive_ack", segment)
        elif repeated_ack:
            sender.duplicate_acks += 1
            self._event("duplicate_ack", segment, ack=segment.ack,
                        number=sender.duplicate_acks,
                        sack=bool(options and options.sack_blocks))
        elif sender.last_ack is None or ack > sender.last_ack:
            sender.duplicate_acks = 0
        if peer.next_seq is not None and ack > max(peer.next_seq, peer.unseen_ack or 0):
            peer.unseen_ack = ack
            self._event("acked_unseen_segment", segment, ack=segment.ack,
                        unseen=ack - peer.next_seq)
        return keep_alive

    def _classify_resend(self, segment: TcpSegment, sender: _Direction, peer: _Direction,
                         seq: int, end: int, size: int, repeated_syn: bool) -> None:
        # Bytes inéditos preenchem uma lacuna; bytes já vistos são reenvio (ou
        # duplicação na rede/captura, indistinguível de forma passiva).
        if segment.payload:
            start = seq + bool(segment.flags & SYN)
            known = sender.store.covers(start, start + len(segment.payload))
        elif size:
            known = end == sender.next_seq  # snaplen só com cabeçalhos: aproximação
        else:
            known = repeated_syn if segment.flags & SYN else sender.fin is not None
        acked = peer.last_ack
        in_window = (0 <= segment.timestamp - sender.next_seq_time
                     < (self.rtt or _REORDER_SECONDS))
        fast = (peer.duplicate_acks >= 2 and acked == seq
                and 0 <= segment.timestamp - peer.last_ack_time < _FAST_RETRANSMIT_SECONDS)
        already_acked = bool(size) and acked is not None and end <= acked
        if fast:
            kind = "fast_retransmission"
        elif not known and in_window:
            kind = "out_of_order"
        elif already_acked:
            kind = "spurious_retransmission"
        else:
            kind = "retransmission"
        self._event(kind, segment, length=size)

    def _store(self, segment: TcpSegment, sender: _Direction, start: int, end: int) -> None:
        captured_end = start + len(segment.payload)
        if captured_end < end:
            sender.truncated.append((captured_end, end))
        if not segment.payload:
            return
        # O último evento já descreve este segmento, se houver um.
        kind = "in_order"
        for event in reversed(self.events):
            if event["packet_index"] != segment.packet_index:
                break
            if event["kind"] == "out_of_order":
                kind = "out_of_order"
            elif event["kind"].endswith("retransmission"):
                kind = "retransmission"
        chunk = _Chunk(start, segment.payload, segment, 0, kind)
        added, repeated, conflicts = sender.store.insert(chunk)
        for low, high in repeated:
            sender.repeated.append({"start": low, "end": high,
                                    "packet_index": segment.packet_index})
        if repeated and added:
            sender.partial_overlaps += 1
        for conflict in conflicts:
            sender.conflicts.append(conflict)
            self._event("overlap_conflict", segment,
                        length=conflict["end"] - conflict["start"])

    # -- resultado -----------------------------------------------------------

    def _roles(self) -> tuple[tuple[str, int], tuple[str, int], str]:
        first, second = self.initiator, self.sides[self.initiator].dst
        if self.syn_from is not None:
            return self.syn_from, self.sides[self.syn_from].dst, "handshake"
        if self.synack_from is not None:
            return self.sides[self.synack_from].dst, self.synack_from, "handshake"
        if first[1] < 1024 <= second[1]:
            return second, first, "port_heuristic"
        if second[1] < 1024 <= first[1]:
            return first, second, "port_heuristic"
        return first, second, "first_packet"

    def _state(self) -> str:
        finished = [side for side in self.sides.values() if side.fin is not None]
        both = len(finished) == len(self.sides)
        if both and all((self.sides[side.dst].last_ack or 0) > (side.fin or 0)
                        for side in finished):
            # Um RST posterior só responde a retransmissões tardias.
            return "closed"
        if self.resets:
            return "reset"
        if finished:
            return "closing" if both else "half_closed"
        if self.ack_packet is not None:
            return "established"
        if self.synack_packet is not None:
            return "syn_received"
        if self.syn_packet is not None:
            return "syn_sent"
        return "midstream"

    def finish(self, stream_id: int) -> TcpStream:
        client, server, source = self._roles()
        return TcpStream(
            stream_id=stream_id, session=self.session, client=client, server=server,
            role_source=source, state=self._state(),
            handshake={
                "complete": self.ack_packet is not None,
                "syn_packet": self.syn_packet,
                "synack_packet": self.synack_packet,
                "ack_packet": self.ack_packet,
                "rtt_seconds": self.rtt,
                # Com reenvio não se sabe qual SYN foi respondido (ambiguidade de Karn).
                "rtt_ambiguous": self.rtt is not None and self.handshake_resends > 0,
            },
            termination={"fins": self.fins, "resets": self.resets},
            first_seen=self.first_seen, last_seen=self.last_seen,
            packet_indexes=self.packets, events=self.events,
            directions={
                CLIENT_TO_SERVER: self._finish_direction(self.sides[client]),
                SERVER_TO_CLIENT: self._finish_direction(self.sides[server]),
            },
        )

    def _finish_direction(self, side: _Direction) -> DirectionResult:
        peer = self.sides[side.dst]
        chunks = side.store.chunks
        base: int | None = None
        if side.isn is not None:
            base = side.isn + 1
        else:
            starts = [chunk.start for chunk in chunks[:1]] + [low for low, _ in side.truncated]
            base = min(starts) if starts else None
            # Um byte de diferença não prova perda: o 1º pacote pode ser keep-alive.
            if side.first_seq is not None and (base is None or base - side.first_seq > 1):
                base = side.first_seq
        if base is not None and chunks and chunks[0].start < base:
            # Bytes anteriores ao ISN não pertencem a esta conexão.
            chunks = [chunk.cut(max(chunk.start, base), chunk.end)
                      for chunk in chunks if chunk.end > base]

        def relative(position: int) -> int:
            return position - (base or 0)

        truncated = _merge_ranges(side.truncated)
        received = list(peer.sacked)
        if base is not None and peer.last_ack is not None and peer.last_ack > base:
            received.append((base, peer.last_ack))
        received = _merge_ranges(received)
        gaps: list[StreamGap] = []
        position = base or 0
        for chunk in chunks:
            if chunk.start > position:
                gaps.extend(self._describe_gap(received, truncated, position, chunk.start))
            position = chunk.end
        expected_end = self._expected_end(side, peer) if base is not None else None
        if expected_end is not None and expected_end > position:
            gaps.extend(self._describe_gap(received, truncated, position, expected_end))
        gaps = [StreamGap(relative(gap.offset), gap.length, gap.seq, gap.cause) for gap in gaps]

        return DirectionResult(
            src_ip=side.src[0], src_port=side.src[1], dst_ip=side.dst[0], dst_port=side.dst[1],
            packet_count=side.packets,
            chunks=[
                StreamChunk(relative(chunk.start), chunk.start % _MOD, chunk.data,
                            chunk.segment.packet_index, chunk.segment.timestamp,
                            chunk.segment_offset, chunk.state, chunk.segment.fragment_packets)
                for chunk in chunks
            ],
            gaps=gaps,
            retransmitted_ranges=[
                {"offset": relative(item["start"]), "length": item["end"] - item["start"],
                 "packet_index": item["packet_index"]}
                for item in side.repeated
            ],
            conflicts=[
                {
                    "offset": relative(item["start"]),
                    "length": item["end"] - item["start"],
                    "kept_packet": item["kept"].segment.packet_index,
                    "kept_hex_preview": item["kept"].data[:_PREVIEW].hex(),
                    "discarded_packet": item["discarded"].segment.packet_index,
                    "discarded_hex_preview": item["discarded"].data[:_PREVIEW].hex(),
                }
                for item in side.conflicts
            ],
            partial_overlaps=side.partial_overlaps,
            start_known=side.isn is not None,
            end_known=side.fin is not None,
            base_seq=None if base is None else base % _MOD,
            data_after_fin=bool(side.fin is not None and chunks and chunks[-1].end > side.fin),
            mss=side.mss, window_scale=side.window_scale, sack_permitted=side.sack_permitted,
        )

    @staticmethod
    def _expected_end(side: _Direction, peer: _Direction) -> int | None:
        if side.fin is not None:
            return side.fin
        ends = [high for _, high in side.truncated]
        if side.next_seq is not None:
            ends.append(side.next_seq)
        if peer.last_ack is not None and side.next_seq is not None:
            # Um único byte além do visto pode ser o FIN não capturado.
            if peer.last_ack - side.next_seq != 1:
                ends.append(peer.last_ack)
        return max(ends) if ends else None

    @staticmethod
    def _describe_gap(received: list[tuple[int, int]], truncated: list[tuple[int, int]],
                      start: int, end: int) -> list[StreamGap]:
        """Divide a lacuna onde a causa observável muda."""
        received = _overlapping(received, start, end)
        truncated = _overlapping(truncated, start, end)
        cuts = {start, end}
        for low, high in received + truncated:
            cuts.update(value for value in (low, high) if start < value < end)
        points = sorted(cuts)
        gaps: list[StreamGap] = []
        for low, high in zip(points, points[1:]):
            if any(a <= low and high <= b for a, b in truncated):
                cause = "snaplen_truncated"
            elif any(a <= low and high <= b for a, b in received):
                cause = "acked_not_captured"
            else:
                cause = "not_observed"
            if gaps and gaps[-1].cause == cause:
                previous = gaps.pop()
                gaps.append(StreamGap(previous.offset, high - previous.offset,
                                      previous.seq, cause))
            else:
                gaps.append(StreamGap(low, high - low, low % _MOD, cause))
        return gaps


class TcpReassembler:
    """Remontador incremental: alimente com ``feed`` e encerre com ``finish``."""

    def __init__(self, *, overlap_policy: OverlapPolicy = "first") -> None:
        if overlap_policy not in ("first", "last"):
            raise ValueError(f"política de sobreposição inválida: {overlap_policy!r}")
        self._policy = overlap_policy
        self._active: dict[tuple, _Session] = {}
        self._sessions: dict[int, _Session] = {}
        self._created = 0
        self.buffered = 0  # payload recebido pelos streams ainda abertos

    def feed(self, segment: TcpSegment) -> None:
        source = (segment.src_ip, segment.src_port)
        target = (segment.dst_ip, segment.dst_port)
        key = (source, target) if source <= target else (target, source)
        session = self._active.get(key)
        if session is None or not session.accepts(segment):
            number = 0 if session is None else session.session + 1
            session = _Session(segment, number, self._policy, self._created)
            self._active[key] = session
            self._sessions[self._created] = session
            self._created += 1
        self.buffered += len(segment.payload)
        session.process(segment)

    def expire(self, now: float, *, idle: float = 300.0, linger: float = 5.0,
               max_bytes: int | None = None) -> list[TcpStream]:
        """Conclui e libera conexões encerradas, ociosas ou além da memória.

        ``linger`` espera retransmissões tardias de conexões já encerradas.
        """
        selected: list[tuple[_Session, str]] = []
        for session in self._sessions.values():
            silent = now - session.last_seen
            if silent >= idle:
                selected.append((session, "idle"))
            elif silent >= linger and session._state() in ("closed", "reset"):
                selected.append((session, "finished"))
        streams = [self._release(session, reason) for session, reason in selected]
        if max_bytes is not None and self.buffered > max_bytes:
            for session in sorted(self._sessions.values(), key=lambda item: -item.buffered):
                if self.buffered <= max_bytes:
                    break
                streams.append(self._release(session, "memory_limit"))
        return streams

    def _release(self, session: _Session, reason: str) -> TcpStream:
        del self._sessions[session.number]
        self.buffered -= session.buffered
        first, second = sorted(side.src for side in session.sides.values()) \
            if len(session.sides) == 2 else (session.initiator, session.initiator)
        if self._active.get((first, second)) is session:
            del self._active[(first, second)]
        stream = session.finish(session.number)
        stream.closed_by = reason
        return stream

    def finish(self) -> list[TcpStream]:
        """Streams na ordem em que surgiram na captura."""
        return [session.finish(number) for number, session in self._sessions.items()]


def reassemble_tcp(
    packets: Iterable[PcapPacket], *, linktype: int = 1,
    overlap_policy: OverlapPolicy = "first", verify_checksum: bool = False,
    use_native: bool | None = None,
) -> ReassemblyResult:
    """Remonta todas as conexões TCP de uma captura."""
    stats = ExtractionStats()
    reassembler = TcpReassembler(overlap_policy=overlap_policy)
    for segment in iter_tcp_segments(
        packets, linktype=linktype, stats=stats,
        verify_checksum=verify_checksum, use_native=use_native,
    ):
        reassembler.feed(segment)
    return ReassemblyResult(reassembler.finish(), stats)
