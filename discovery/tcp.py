"""TCP port probing helpers."""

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


def scan_port(host: str, port: int, timeout: float = 1.0) -> ScanResult:
    """Probe one TCP port and return its observed connection outcome.

    File-descriptor exhaustion (EMFILE/ENFILE) is re-raised: it describes the
    scanner, not the port, and must reach the orchestrator unmasked.
    """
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
        if exc.errno in _FILE_DESCRIPTOR_ERRNOS:
            raise
        detail = f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__
        return ScanResult(host, port, "tcp", "unknown", detail, reason="socket_error")
