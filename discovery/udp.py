"""UDP port probing helpers."""

import socket

from discovery.result import ScanResult


def scan_udp_port(host: str, port: int, timeout: float = 1.0) -> ScanResult:
    """Send an empty UDP datagram and report only what the probe observed.

    A timeout is reported as ``open|filtered`` because UDP provides no
    connection handshake and silence cannot distinguish those states.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            # Connecting a UDP socket does not create a handshake. It selects
            # the peer and filters received datagrams to that peer.
            sock.connect((host, port))
            sock.send(b"")
            sock.recvfrom(1024)
            return ScanResult(host, port, "udp", "open", "received a UDP response")
    except socket.timeout:
        return ScanResult(
            host,
            port,
            "udp",
            "open|filtered",
            "no response before timeout",
            reason="timeout",
        )
    except ConnectionRefusedError:
        return ScanResult(
            host, port, "udp", "closed", "destination reported the port unreachable"
        )
    except ConnectionResetError as exc:
        detail = f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__
        return ScanResult(
            host, port, "udp", "unknown", detail, reason="connection_reset"
        )
    except OSError as exc:
        detail = f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__
        return ScanResult(host, port, "udp", "unknown", detail, reason="socket_error")
