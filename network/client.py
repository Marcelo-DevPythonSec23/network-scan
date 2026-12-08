"""TCP and UDP client session creation."""

import ipaddress
import socket

from discovery.dns import resolve_ipv4
from network.errors import ConnectionTimeout, NetworkSocketError
from network.session import NetworkSession


def _source_tuple(
    source_address: str | None, source_port: int | None
) -> tuple[str, int] | None:
    if source_address is None and source_port is None:
        return None
    address = str(ipaddress.IPv4Address(source_address or "0.0.0.0"))
    port = 0 if source_port is None else source_port
    if not 0 <= port <= 65535:
        raise ValueError("source port must be between 0 and 65535")
    return address, port


def connect_tcp(
    host: str,
    port: int,
    timeout: float = 10.0,
    *,
    source_address: str | None = None,
    source_port: int | None = None,
) -> NetworkSession:
    """Resolve IPv4 and establish a TCP stream session."""
    source = _source_tuple(source_address, source_port)
    try:
        addresses = resolve_ipv4(host)
    except OSError as exc:
        raise NetworkSocketError(f"could not resolve {host}: {exc}") from exc
    last_error: OSError | None = None
    last_timeout: tuple[str, socket.timeout] | None = None
    for address in addresses:
        sock: socket.socket | None = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            if source is not None:
                sock.bind(source)
            sock.connect((address, port))
            return NetworkSession(
                sock, "tcp", remote_endpoint=(address, port), connected=True
            )
        except socket.timeout as exc:
            last_timeout = (address, exc)
            last_error = exc
            if sock is not None:
                sock.close()
        except OSError as exc:
            last_error = exc
            if sock is not None:
                sock.close()
    if last_error is None:
        raise NetworkSocketError(f"no IPv4 address found for {host}")
    if last_timeout is not None and (len(addresses) == 1 or isinstance(last_error, socket.timeout)):
        timed_address, timed_exc = last_timeout
        target_display = timed_address if len(addresses) == 1 else host
        raise ConnectionTimeout(
            f"TCP connection to {target_display}:{port} timed out"
        ) from timed_exc
    raise NetworkSocketError(
        f"could not connect to {host}:{port}: {last_error}"
    ) from last_error


def connect_udp(
    host: str,
    port: int,
    timeout: float = 10.0,
    *,
    source_address: str | None = None,
    source_port: int | None = None,
) -> NetworkSession:
    """Select an IPv4 UDP peer; no handshake or datagram is sent here."""
    source = _source_tuple(source_address, source_port)
    try:
        addresses = resolve_ipv4(host)
    except OSError as exc:
        raise NetworkSocketError(f"could not resolve {host}: {exc}") from exc
    last_error: OSError | None = None
    last_timeout: tuple[str, socket.timeout] | None = None
    for address in addresses:
        sock: socket.socket | None = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(timeout)
            if source is not None:
                sock.bind(source)
            sock.connect((address, port))
            return NetworkSession(
                sock, "udp", remote_endpoint=(address, port), connected=True
            )
        except socket.timeout as exc:
            last_timeout = (address, exc)
            last_error = exc
            if sock is not None:
                sock.close()
        except OSError as exc:
            last_error = exc
            if sock is not None:
                sock.close()
    if last_error is None:
        raise NetworkSocketError(f"no IPv4 address found for {host}")
    if last_timeout is not None and (len(addresses) == 1 or isinstance(last_error, socket.timeout)):
        timed_address, timed_exc = last_timeout
        target_display = timed_address if len(addresses) == 1 else host
        raise ConnectionTimeout(
            f"UDP peer selection for {target_display}:{port} timed out"
        ) from timed_exc
    raise NetworkSocketError(
        f"could not select UDP peer {host}:{port}: {last_error}"
    ) from last_error
