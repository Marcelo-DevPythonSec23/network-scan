"""Visão de um stream TCP remontado para dissectors de aplicação.

Lacunas são visíveis: ``read`` devolve menos bytes que o pedido quando encontra
uma, em vez de emendar trechos que não eram vizinhos.
"""

from __future__ import annotations

from bisect import bisect_right

from traffic.dissect.base import Message
from traffic.reassembly import CLIENT_TO_SERVER, SERVER_TO_CLIENT, DirectionResult, TcpStream


class StreamSide:
    """Um sentido da conexão, endereçado por posição no stream."""

    def __init__(self, name: str, result: DirectionResult, closed: bool) -> None:
        self.name = name
        self.result = result
        self.closed = closed  # FIN deste sentido observado
        self._chunks = result.chunks
        self._offsets = [chunk.offset for chunk in self._chunks]
        self._runs: list[tuple[int, bytes]] = []
        pieces: list[bytes] = []
        start = position = 0
        for chunk in self._chunks:
            if pieces and chunk.offset != position:
                self._runs.append((start, b"".join(pieces)))
                pieces = []
            if not pieces:
                start = chunk.offset
            pieces.append(chunk.data)
            position = chunk.offset + chunk.length
        if pieces:
            self._runs.append((start, b"".join(pieces)))
        self._starts = [item[0] for item in self._runs]
        # Só o FIN prova o fim; uma lacuna final também ocupa espaço no stream.
        self.end = max([position] + [gap.offset + gap.length for gap in result.gaps])
        # Instante e pacote em que cada trecho passou a ser entregável.
        self._ready: list[tuple[float, int]] = []
        time, packet = 0.0, -1
        for chunk in self._chunks:
            time, packet = max(time, chunk.timestamp), max(packet, chunk.packet_index)
            self._ready.append((time, packet))

    @property
    def has_gaps(self) -> bool:
        return bool(self.result.gaps)

    def _run(self, offset: int) -> tuple[int, bytes] | None:
        index = bisect_right(self._starts, offset) - 1
        if index >= 0 and offset < self._starts[index] + len(self._runs[index][1]):
            return self._runs[index]
        return None

    def read(self, offset: int, size: int) -> bytes:
        """Até ``size`` bytes contíguos a partir de ``offset``."""
        run = self._run(offset)
        return b"" if run is None else run[1][offset - run[0] : offset - run[0] + size]

    def find(self, needle: bytes, offset: int, limit: int) -> int:
        """Posição de ``needle`` no trecho contíguo, ou -1."""
        run = self._run(offset)
        if run is None:
            return -1
        found = run[1].find(needle, offset - run[0], offset - run[0] + limit)
        return -1 if found < 0 else found + run[0]

    def missing(self, start: int, end: int) -> int:
        """Bytes ausentes em ``[start, end)``, incluindo os ainda não vistos."""
        held = 0
        index = max(bisect_right(self._starts, start) - 1, 0)
        for at, data in self._runs[index:]:
            if at >= end:
                break
            held += max(0, min(end, at + len(data)) - max(start, at))
        return max(0, end - start - held)

    def segment_starts(self, offset: int) -> list[int]:
        """Inícios de trecho a partir de ``offset``, úteis para ressincronizar."""
        return self._offsets[max(bisect_right(self._offsets, offset) - 1, 0) :]

    def provenance(self, start: int, end: int) -> tuple[float, float, tuple[int, ...]]:
        """Instante inicial, final e pacotes que tornaram o intervalo legível."""
        if not self._chunks:
            return 0.0, 0.0, ()
        first = max(bisect_right(self._offsets, start) - 1, 0)
        last = max(bisect_right(self._offsets, max(end - 1, start)) - 1, first)
        packets = (self._chunks[first].packet_index, self._ready[last][1])
        return (self._chunks[first].timestamp, self._ready[last][0],
                packets if packets[0] != packets[1] else packets[:1])

    def message(self, protocol: str, kind: str, fields: dict, summary: str, start: int, end: int,
                *, complete: bool = True, errors: list[str] | None = None) -> Message:
        begin, finish, packets = self.provenance(start, end)
        return Message(protocol, kind, self.name, fields, summary, begin, finish, packets,
                       start, end - start, complete, errors or [])


class Conversation:
    """Os dois sentidos de uma conexão, na ordem cliente, servidor."""

    def __init__(self, stream: TcpStream) -> None:
        self.stream = stream
        sides = stream.directions
        self.client = StreamSide(CLIENT_TO_SERVER, sides[CLIENT_TO_SERVER],
                                 sides[CLIENT_TO_SERVER].end_known)
        self.server = StreamSide(SERVER_TO_CLIENT, sides[SERVER_TO_CLIENT],
                                 sides[SERVER_TO_CLIENT].end_known)
        self.sides = (self.client, self.server)
