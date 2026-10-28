"""TCP port probing helpers."""

import socket

from discovery.result import ScanResult


def scan_port(host: str, port: int, timeout: float = 1.0) -> ScanResult:
    """Probe one TCP port and return its observed connection outcome."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return ScanResult(host, port, "tcp", "open")
    except ConnectionRefusedError:
        return ScanResult(host, port, "tcp", "closed")
    except socket.timeout:
        return ScanResult(
            host, port, "tcp", "unknown", "connection timed out", reason="timeout"
        )
    except ConnectionResetError as exc:
        return ScanResult(
            host,
            port,
            "tcp",
            "unknown",
            f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__,
            reason="connection_reset",
        )
    except OSError as exc:
        detail = f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__
        return ScanResult(host, port, "tcp", "unknown", detail, reason="socket_error")
