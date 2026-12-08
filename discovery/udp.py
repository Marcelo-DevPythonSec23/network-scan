"""UDP port probing helpers."""

import errno
import socket

from discovery.result import ScanResult

# File-descriptor exhaustion (EMFILE/ENFILE) is a condition of the scanning
# process -- too many concurrent sockets for the process limit -- and not an
# observed property of the probed port. Converting it to
# ScanResult(state="unknown", reason="socket_error") would present a
# scanner-side failure as a network observation and hide the real cause from
# the operator (AGENTS.md §4.2: "não esconda erros"). These errnos are
# re-raised so the orchestrator can report them with actionable guidance;
# every other OSError keeps being converted to port state "unknown" with
# reason "socket_error", preserving the probe contract.
_FILE_DESCRIPTOR_ERRNOS = frozenset({errno.EMFILE, errno.ENFILE})


def scan_udp_port(host: str, port: int, timeout: float = 1.0) -> ScanResult:
    """Send an empty UDP datagram and report only what the probe observed.

    A timeout is reported as ``open|filtered`` because UDP provides no
    connection handshake and silence cannot distinguish those states.
    File-descriptor exhaustion (EMFILE/ENFILE) is re-raised: it describes the
    scanner, not the port, and must reach the orchestrator unmasked.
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
        if exc.errno in _FILE_DESCRIPTOR_ERRNOS:
            raise
        detail = f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__
        return ScanResult(host, port, "udp", "unknown", detail, reason="socket_error")
