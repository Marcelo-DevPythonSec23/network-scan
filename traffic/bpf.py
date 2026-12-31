"""Filtros BPF reais, compilados e executados pela libpcap.

Não há linguagem própria aqui: a expressão segue ``pcap-filter(7)``. O filtro é
aplicado a pacotes já lidos (``pcap_offline_filter``), o que preserva índice,
interface e precisão de tempo do arquivo original. Como o bytecode depende do
enlace, capturas PCAPNG com interfaces mistas usam um programa por linktype.

A libpcap resolve nomes: ``host exemplo.com`` provoca consulta DNS. Use
endereços numéricos quando a análise precisar ser estritamente passiva.
"""

from __future__ import annotations

import ctypes
import threading
from dataclasses import dataclass
from typing import Iterable, Iterator

from traffic.libpcap_backend import (
    _NETMASK_UNKNOWN, _BpfProgram, _PcapPkthdr, _text, load_libpcap,
)
from traffic.pcap import PcapPacket, packet_linktype

MAX_SNAPLEN = 262144
# pcap_compile só é reentrante a partir da libpcap 1.8.
_COMPILE_LOCK = threading.Lock()


class BpfError(OSError):
    """Expressão BPF inválida ou impossível no linktype informado."""


class BpfUnavailableError(BpfError):
    """A libpcap não está instalada neste sistema."""


@dataclass(frozen=True)
class BpfInstruction:
    code: int
    jt: int
    jf: int
    k: int
    text: str

    def to_dict(self) -> dict:
        return {"code": self.code, "jt": self.jt, "jf": self.jf, "k": self.k,
                "text": self.text}


def _library() -> ctypes.CDLL:
    try:
        return load_libpcap()
    except (OSError, AttributeError) as exc:
        raise BpfUnavailableError("filtros BPF exigem a libpcap instalada") from exc


def compile_on_handle(lib: ctypes.CDLL, handle: int, expression: str, *,
                      optimize: bool = True, netmask: int = _NETMASK_UNKNOWN) -> _BpfProgram:
    """Compila em um handle aberto; quem chama libera com ``pcap_freecode``."""
    if "\0" in expression:
        # Em C a expressão terminaria no NUL e o resto seria ignorado em silêncio.
        raise BpfError("expressão BPF contém caractere NUL")
    program = _BpfProgram()
    with _COMPILE_LOCK:
        status = lib.pcap_compile(handle, ctypes.byref(program), expression.encode("utf-8"),
                                  int(optimize), netmask)
        if status != 0:
            detail = _text(lib.pcap_geterr(handle), "erro desconhecido").strip()
            raise BpfError(f"filtro BPF inválido: {detail}")
    return program


def resolve_linktype(value: str | int) -> int:
    """Aceita número ou nome DLT (``EN10MB``, ``RAW``, ``LINUX_SLL``...)."""
    text = str(value).strip()
    if text.isdigit():
        return int(text)
    number = _library().pcap_datalink_name_to_val(text.encode("utf-8"))
    if number < 0:
        raise BpfError(f"linktype desconhecido: {text}")
    return number


def linktype_name(linktype: int) -> str | None:
    name = _library().pcap_datalink_val_to_name(_to_dlt(linktype))
    return name.decode("ascii") if name else None


def _to_dlt(linktype: int) -> int:
    # Em arquivos RAW é 101; a API da libpcap no Linux usa DLT_RAW = 12.
    return 12 if linktype == 101 else linktype


class BpfFilter:
    """Programa BPF compilado para um linktype.

    Depois de compilado é somente leitura: ``matches`` pode ser chamado por
    várias threads, desde que ``close`` não ocorra ao mesmo tempo.
    """

    def __init__(self, expression: str, *, linktype: int = 1, snaplen: int = MAX_SNAPLEN,
                 optimize: bool = True, netmask: int = _NETMASK_UNKNOWN) -> None:
        self._program: _BpfProgram | None = None
        self.expression = expression
        self.linktype = linktype
        self._lib = _library()
        handle = self._lib.pcap_open_dead(_to_dlt(linktype), snaplen)
        if not handle:
            raise BpfError("pcap_open_dead falhou")
        try:
            self._program = compile_on_handle(self._lib, handle, expression,
                                              optimize=optimize, netmask=netmask)
        finally:
            self._lib.pcap_close(handle)

    def matches(self, data: bytes, original_len: int | None = None) -> bool:
        if self._program is None:
            raise ValueError("filtro BPF já encerrado")
        size = len(data)
        header = _PcapPkthdr(0, 0, size, size if original_len is None else original_len)
        return self._lib.pcap_offline_filter(self._program, header, data) != 0

    @property
    def instructions(self) -> tuple[BpfInstruction, ...]:
        if self._program is None:
            raise ValueError("filtro BPF já encerrado")
        result = []
        for index in range(self._program.bf_len):
            raw = self._program.bf_insns[index]
            image = self._lib.bpf_image(ctypes.byref(raw), index)
            result.append(BpfInstruction(raw.code, raw.jt, raw.jf, raw.k,
                                         _text(image, "").rstrip()))
        return tuple(result)

    def close(self) -> None:
        if self._program is not None:
            self._lib.pcap_freecode(self._program)
            self._program = None

    def __enter__(self) -> "BpfFilter":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def __del__(self) -> None:
        self.close()


def iter_filter(packets: Iterable[PcapPacket], expression: str, *,
                linktype: int = 1) -> Iterator[PcapPacket]:
    """Seleciona pacotes com BPF, sob demanda, sem alterar índices nem metadados.

    A expressão é validada na chamada, antes do primeiro pacote.
    """
    programs = {linktype: BpfFilter(expression, linktype=linktype)}

    def select() -> Iterator[PcapPacket]:
        try:
            for packet in packets:
                link = packet_linktype(packet, linktype)
                program = programs.get(link)
                if program is None:
                    program = programs[link] = BpfFilter(expression, linktype=link)
                if program.matches(packet.data, packet.original_len):
                    yield packet
        finally:
            for program in programs.values():
                program.close()

    return select()


def filter_packets(packets: Iterable[PcapPacket], expression: str, *,
                   linktype: int = 1) -> list[PcapPacket]:
    """Versão em lista de :func:`iter_filter`."""
    return list(iter_filter(packets, expression, linktype=linktype))
