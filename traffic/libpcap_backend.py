"""Backend opcional libpcap via ctypes: leitura offline, captura e BPF nativo.

Contrato de memória: buffers entregues pela libpcap valem apenas até a próxima
leitura, por isso são sempre copiados para ``bytes`` antes de retornar. Handles
e programas BPF são liberados pelo objeto que os criou.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import select
import time
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Callable

_ERRBUF_SIZE = 256
_NETMASK_UNKNOWN = 0xFFFFFFFF


class _PcapPkthdr(ctypes.Structure):
    _fields_ = [
        ("tv_sec", ctypes.c_long),
        ("tv_usec", ctypes.c_long),
        ("caplen", ctypes.c_uint32),
        ("len", ctypes.c_uint32),
    ]


class _BpfInsn(ctypes.Structure):
    _fields_ = [
        ("code", ctypes.c_ushort),
        ("jt", ctypes.c_ubyte),
        ("jf", ctypes.c_ubyte),
        ("k", ctypes.c_uint32),
    ]


class _BpfProgram(ctypes.Structure):
    _fields_ = [("bf_len", ctypes.c_uint), ("bf_insns", ctypes.POINTER(_BpfInsn))]


class _PcapStat(ctypes.Structure):
    _fields_ = [
        ("ps_recv", ctypes.c_uint), ("ps_drop", ctypes.c_uint), ("ps_ifdrop", ctypes.c_uint),
        # Campos que a libpcap acrescenta em outras plataformas; reserva o espaço.
        ("reserved", ctypes.c_uint * 5),
    ]


@lru_cache(maxsize=1)
def load_libpcap() -> ctypes.CDLL:
    """Carrega a libpcap e declara os protótipos usados. ``OSError`` se ausente."""
    lib = ctypes.CDLL(ctypes.util.find_library("pcap") or "libpcap.so.0.8")
    handle, text, integer = ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int
    program = ctypes.POINTER(_BpfProgram)
    header = ctypes.POINTER(_PcapPkthdr)
    data = ctypes.POINTER(ctypes.c_ubyte)
    prototypes: dict[str, tuple[object, list]] = {
        "pcap_open_offline": (handle, [text, text]),
        "pcap_open_dead": (handle, [integer, integer]),
        "pcap_create": (handle, [text, text]),
        "pcap_set_snaplen": (integer, [handle, integer]),
        "pcap_set_promisc": (integer, [handle, integer]),
        "pcap_set_timeout": (integer, [handle, integer]),
        "pcap_set_buffer_size": (integer, [handle, integer]),
        "pcap_activate": (integer, [handle]),
        "pcap_setnonblock": (integer, [handle, integer, text]),
        "pcap_get_selectable_fd": (integer, [handle]),
        "pcap_datalink": (integer, [handle]),
        "pcap_next_ex": (integer, [handle, ctypes.POINTER(header), ctypes.POINTER(data)]),
        "pcap_stats": (integer, [handle, ctypes.POINTER(_PcapStat)]),
        "pcap_close": (None, [handle]),
        "pcap_geterr": (text, [handle]),
        "pcap_statustostr": (text, [integer]),
        "pcap_compile": (integer, [handle, program, text, integer, ctypes.c_uint32]),
        "pcap_setfilter": (integer, [handle, program]),
        "pcap_freecode": (None, [program]),
        "pcap_offline_filter": (integer, [program, header, text]),
        "pcap_datalink_name_to_val": (integer, [text]),
        "pcap_datalink_val_to_name": (text, [integer]),
        "pcap_lib_version": (text, []),
        "bpf_image": (text, [ctypes.POINTER(_BpfInsn), integer]),
    }
    for name, (restype, argtypes) in prototypes.items():
        function = getattr(lib, name)
        function.restype = restype
        function.argtypes = argtypes
    return lib


def is_available() -> bool:
    try:
        load_libpcap()
        return True
    except (OSError, AttributeError):
        return False


def _text(value: bytes | None, fallback: str) -> str:
    return value.decode("utf-8", errors="replace") if value else fallback


def _apply_filter(lib: ctypes.CDLL, handle: int, bpf_filter: str | None) -> None:
    """Compila para o linktype do handle e instala o filtro (kernel, se ao vivo)."""
    if not bpf_filter:
        return
    from traffic.bpf import compile_on_handle

    program = compile_on_handle(lib, handle, bpf_filter)
    try:
        if lib.pcap_setfilter(handle, ctypes.byref(program)) != 0:
            raise OSError(f"falha ao aplicar o filtro BPF: "
                          f"{_text(lib.pcap_geterr(handle), 'pcap_setfilter')}")
    finally:
        lib.pcap_freecode(ctypes.byref(program))


def _next_packet(lib: ctypes.CDLL, handle: int) -> tuple[int, dict | None]:
    header = ctypes.POINTER(_PcapPkthdr)()
    data = ctypes.POINTER(ctypes.c_ubyte)()
    status = lib.pcap_next_ex(handle, ctypes.byref(header), ctypes.byref(data))
    if status != 1:
        return status, None
    fields = header.contents
    return status, {
        "timestamp": float(fields.tv_sec) + float(fields.tv_usec) / 1_000_000.0,
        "captured_len": int(fields.caplen),
        "original_len": int(fields.len),
        "data": ctypes.string_at(data, fields.caplen),
    }


def read_offline_packets(path: str, *, bpf_filter: str | None = None) -> list[dict]:
    """Lê um arquivo de captura pela libpcap.

    Os índices do arquivo não são preservados quando há filtro; para isso use
    :func:`traffic.bpf.filter_packets` sobre ``traffic.pcap.read_capture``.
    """
    lib = load_libpcap()
    errbuf = ctypes.create_string_buffer(_ERRBUF_SIZE)
    handle = lib.pcap_open_offline(path.encode("utf-8"), errbuf)
    if not handle:
        raise OSError(_text(errbuf.value, "pcap_open_offline falhou"))
    packets: list[dict] = []
    try:
        _apply_filter(lib, handle, bpf_filter)
        while True:
            status, packet = _next_packet(lib, handle)
            if packet is not None:
                packets.append(packet)
            elif status == -2:
                return packets
            elif status < 0:
                raise OSError(_text(lib.pcap_geterr(handle), "leitura pela libpcap falhou"))
    finally:
        lib.pcap_close(handle)


@dataclass
class LiveCaptureResult:
    """Pacotes capturados e contadores do próprio mecanismo de captura.

    ``dropped_by_kernel`` e ``dropped_by_interface`` são perdas *locais* de
    captura; não dizem nada sobre perdas ocorridas na rede.
    """

    linktype: int
    packets: list[dict] = field(default_factory=list)
    received_by_filter: int | None = None
    dropped_by_kernel: int | None = None
    dropped_by_interface: int | None = None
    duration_seconds: float = 0.0
    warnings: list[str] = field(default_factory=list)

    def statistics(self) -> dict:
        return {
            "captured": len(self.packets),
            "received_by_filter": self.received_by_filter,
            "dropped_by_kernel": self.dropped_by_kernel,
            "dropped_by_interface": self.dropped_by_interface,
            "duration_seconds": self.duration_seconds,
        }


class LiveCapture:
    """Captura aberta, com o filtro BPF executado no kernel.

    ``poll`` devolve um pacote, ou ``None`` se nada chegou no tempo dado; assim
    quem consome pode encerrar mesmo sem tráfego. Requer privilégio de captura
    (root ou ``CAP_NET_RAW``); erros da libpcap viram ``OSError``.
    """

    def __init__(self, interface: str | None = None, *, bpf_filter: str | None = None,
                 snaplen: int = 262144, buffer_size: int | None = None,
                 promiscuous: bool = True) -> None:
        self._handle = None
        if snaplen <= 0:
            raise ValueError("snaplen deve ser positivo")
        if buffer_size is not None and buffer_size <= 0:
            raise ValueError("buffer de captura deve ser positivo")
        self._lib = lib = load_libpcap()
        self.interface = interface or "any"
        self.snaplen = snaplen
        self.warnings: list[str] = []
        errbuf = ctypes.create_string_buffer(_ERRBUF_SIZE)
        handle = lib.pcap_create(self.interface.encode("utf-8"), errbuf)
        if not handle:
            raise OSError(_text(errbuf.value, "pcap_create falhou"))
        self._handle = handle
        try:
            lib.pcap_set_snaplen(handle, snaplen)
            # O dispositivo "any" não aceita modo promíscuo.
            lib.pcap_set_promisc(handle, int(promiscuous and self.interface != "any"))
            lib.pcap_set_timeout(handle, 100)
            if buffer_size is not None:
                lib.pcap_set_buffer_size(handle, buffer_size)
            status = lib.pcap_activate(handle)
            detail = _text(lib.pcap_geterr(handle), "") or _text(lib.pcap_statustostr(status), "")
            if status < 0:
                raise OSError(f"não foi possível iniciar a captura: {detail}")
            if status > 0:
                self.warnings.append(detail)
            self.linktype = lib.pcap_datalink(handle)
            _apply_filter(lib, handle, bpf_filter)
            # O timeout da libpcap só corre após o primeiro pacote: sem tráfego, uma
            # leitura bloqueante nunca retornaria. Por isso a espera é feita aqui.
            if lib.pcap_setnonblock(handle, 1, errbuf) != 0:
                raise OSError(_text(errbuf.value, "pcap_setnonblock falhou"))
            self._descriptor = lib.pcap_get_selectable_fd(handle)
        except BaseException:
            self.close()
            raise

    def poll(self, wait: float = 0.1) -> dict | None:
        if self._handle is None:
            raise OSError("captura encerrada")
        for attempt in range(2):
            status, packet = _next_packet(self._lib, self._handle)
            if packet is not None:
                return packet
            if status < 0:
                raise OSError(_text(self._lib.pcap_geterr(self._handle), "erro da libpcap"))
            if attempt == 0 and wait > 0:
                if self._descriptor >= 0:
                    select.select([self._descriptor], [], [], wait)
                else:
                    time.sleep(min(wait, 0.01))
        return None

    def counters(self) -> dict[str, int | None]:
        """Contadores da libpcap: perdas locais da captura, não da rede."""
        stats = _PcapStat()
        if self._handle is None or self._lib.pcap_stats(self._handle, ctypes.byref(stats)) != 0:
            return {"received_by_filter": None, "dropped_by_kernel": None,
                    "dropped_by_interface": None}
        return {"received_by_filter": stats.ps_recv, "dropped_by_kernel": stats.ps_drop,
                "dropped_by_interface": stats.ps_ifdrop}

    def close(self) -> None:
        handle, self._handle = self._handle, None
        if handle is not None:
            self._lib.pcap_close(handle)

    def __enter__(self) -> "LiveCapture":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


def capture_live(
    *, interface: str | None = None, timeout: float = 10.0, max_packets: int = 1000,
    bpf_filter: str | None = None, snaplen: int = 262144, buffer_size: int | None = None,
    promiscuous: bool = True, on_ready: Callable[[], None] | None = None,
) -> LiveCaptureResult:
    """Captura limitada, devolvida inteira; ``on_ready`` avisa que o filtro está ativo."""
    with LiveCapture(interface, bpf_filter=bpf_filter, snaplen=snaplen, buffer_size=buffer_size,
                     promiscuous=promiscuous) as capture:
        result = LiveCaptureResult(linktype=capture.linktype, warnings=capture.warnings)
        if on_ready is not None:
            on_ready()
        start = time.monotonic()
        while len(result.packets) < max_packets:
            remaining = start + timeout - time.monotonic()
            if remaining <= 0:
                break
            try:
                packet = capture.poll(min(remaining, 0.1))
            except OSError as exc:
                # O que já foi capturado continua válido (ex.: interface caiu).
                result.warnings.append(f"captura interrompida: {exc}")
                break
            if packet is not None:
                result.packets.append(packet)
        result.duration_seconds = time.monotonic() - start
        counters = capture.counters()
        result.received_by_filter = counters["received_by_filter"]
        result.dropped_by_kernel = counters["dropped_by_kernel"]
        result.dropped_by_interface = counters["dropped_by_interface"]
        return result


def capture_live_packets(
    *, interface: str | None = None, timeout: float = 10.0, max_packets: int = 1000,
    bpf_filter: str | None = None,
) -> list[dict]:
    """Atalho de :func:`capture_live` que devolve somente os pacotes."""
    return capture_live(interface=interface, timeout=timeout, max_packets=max_packets,
                        bpf_filter=bpf_filter).packets
