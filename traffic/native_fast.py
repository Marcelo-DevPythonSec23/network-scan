"""Optional native C helper (ctypes) for fast packet header parsing.

This is a small, safe hybrid-Python+C proof for hot-path parsing. It does not
replace the full Python parser; it provides an optional validated fast path.
"""

from __future__ import annotations

import ctypes
from pathlib import Path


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
