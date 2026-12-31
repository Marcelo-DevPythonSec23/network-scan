"""Optional libpcap backend (ctypes) for hybrid Python+C integration.

Uses libpcap when available for offline packet reading. Falls back is handled
by callers. This is a minimal safe integration, not full feature parity.
"""

from __future__ import annotations

import ctypes
import ctypes.util


class _PcapPkthdr(ctypes.Structure):
    _fields_ = [
        ("tv_sec", ctypes.c_long),
        ("tv_usec", ctypes.c_long),
        ("caplen", ctypes.c_uint32),
        ("len", ctypes.c_uint32),
    ]


def load_libpcap():
    name = ctypes.util.find_library("pcap") or "libpcap.so.0.8"
    return ctypes.CDLL(name)


def is_available() -> bool:
    try:
        lib = load_libpcap()
        return bool(getattr(lib, "pcap_open_offline", None))
    except Exception:
        return False


def read_offline_packets(path: str) -> list[dict]:
    """Read packets from a pcap file via libpcap. Returns dicts with timestamp/data/orig_len."""
    lib = load_libpcap()
    lib.pcap_open_offline.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
    lib.pcap_open_offline.restype = ctypes.c_void_p
    lib.pcap_next_ex.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.POINTER(_PcapPkthdr)), ctypes.POINTER(ctypes.POINTER(ctypes.c_ubyte))]
    lib.pcap_next_ex.restype = ctypes.c_int
    lib.pcap_close.argtypes = [ctypes.c_void_p]
    lib.pcap_close.restype = None

    errbuf = ctypes.create_string_buffer(256)
    handle = lib.pcap_open_offline(path.encode("utf-8"), errbuf)
    if not handle:
        raise OSError(errbuf.value.decode("utf-8", errors="replace") or "pcap_open_offline failed")
    packets = []
    try:
        hdr_ptr = ctypes.POINTER(_PcapPkthdr)()
        data_ptr = ctypes.POINTER(ctypes.c_ubyte)()
        while True:
            rc = lib.pcap_next_ex(handle, ctypes.byref(hdr_ptr), ctypes.byref(data_ptr))
            if rc == 0:
                continue
            if rc == -2:
                break
            if rc < 0:
                break
            hdr = hdr_ptr.contents
            data = bytes(ctypes.string_at(data_ptr, hdr.caplen))
            packets.append({
                "timestamp": float(hdr.tv_sec) + (float(hdr.tv_usec) / 1_000_000.0),
                "captured_len": int(hdr.caplen),
                "original_len": int(hdr.len),
                "data": data,
            })
    finally:
        lib.pcap_close(handle)
    return packets
