"""Optional native C helper (ctypes) for fast packet header parsing.

This is a small, safe hybrid-Python+C proof for hot-path parsing. It does not
replace the full Python parser; it provides an optional validated fast path.
"""

from __future__ import annotations

import ctypes
import struct
from array import array
from pathlib import Path

ABI_VERSION = 2
STATUS_FALLBACK, STATUS_TCP, STATUS_NOT_TCP = 0, 1, 2
_ROW = struct.Struct("=12I")


_LIB = None


def _load():
    global _LIB
    if _LIB is not None:
        return _LIB
    path = Path(__file__).resolve().parents[1] / "native" / "libtraffic_fast.so"
    if not path.exists():
        return None
    lib = ctypes.CDLL(str(path))
    lib.ns_parse_ipv4_tcp.argtypes = [
        ctypes.c_char_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.POINTER(ctypes.c_uint16),
        ctypes.POINTER(ctypes.c_uint16),
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.POINTER(ctypes.c_uint32),
    ]
    lib.ns_parse_ipv4_tcp.restype = ctypes.c_int
    _LIB = lib
    return _LIB


def is_available() -> bool:
    try:
        return _load() is not None
    except Exception:
        return False


def parse_ipv4_tcp(data: bytes) -> dict | None:
    lib = _load()
    if lib is None:
        return None
    src_ip = ctypes.c_uint32()
    dst_ip = ctypes.c_uint32()
    src_port = ctypes.c_uint16()
    dst_port = ctypes.c_uint16()
    tcp_flags = ctypes.c_uint8()
    payload_len = ctypes.c_uint32()
    ok = lib.ns_parse_ipv4_tcp(
        data,
        len(data),
        ctypes.byref(src_ip),
        ctypes.byref(dst_ip),
        ctypes.byref(src_port),
        ctypes.byref(dst_port),
        ctypes.byref(tcp_flags),
        ctypes.byref(payload_len),
    )
    if not ok:
        return None
    def _ip(v: int) -> str:
        return ".".join(str((v >> shift) & 0xFF) for shift in (24, 16, 8, 0))
    return {
        "src_ip": _ip(src_ip.value),
        "dst_ip": _ip(dst_ip.value),
        "src_port": int(src_port.value),
        "dst_port": int(dst_port.value),
        "tcp_flags": int(tcp_flags.value),
        "payload_len": int(payload_len.value),
    }


_BATCH = None


def _load_batch():
    """Função de lote, somente se a biblioteca tiver a ABI esperada."""
    global _BATCH
    if _BATCH is not None:
        return _BATCH
    lib = _load()
    # Uma .so antiga não exporta a versão: nesse caso usa-se o caminho Python.
    if lib is None or not hasattr(lib, "ns_abi_version"):
        return None
    lib.ns_abi_version.argtypes = []
    lib.ns_abi_version.restype = ctypes.c_uint32
    if lib.ns_abi_version() != ABI_VERSION:
        return None
    function = lib.ns_parse_tcp_batch
    function.argtypes = [
        ctypes.c_char_p, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p,
    ]
    function.restype = ctypes.c_uint32
    _BATCH = function
    return _BATCH


def batch_available() -> bool:
    try:
        return array("I").itemsize == 4 and _load_batch() is not None
    except OSError:
        return False


def parse_tcp_batch(frames: list[bytes]) -> list[tuple[int, ...]]:
    """Extrai metadados TCP de quadros Ethernet em uma única chamada nativa.

    Os buffers pertencem ao Python e vivem durante toda a chamada; o C não
    retém ponteiros. Cada linha segue a ordem de campos de ``parse_tcp`` em
    ``native/traffic_fast.c``.
    """
    function = _load_batch()
    if function is None:
        raise RuntimeError("biblioteca nativa indisponível ou com ABI incompatível")
    if not frames:
        return []
    buffer = b"".join(frames)
    lengths = array("I", map(len, frames))
    output = ctypes.create_string_buffer(_ROW.size * len(frames))
    done = function(buffer, len(buffer), lengths.buffer_info()[0], len(frames), output)
    if done != len(frames):
        raise RuntimeError(f"lote nativo interrompido no quadro {done} de {len(frames)}")
    return list(_ROW.iter_unpack(output.raw))
