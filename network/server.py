"""Single-peer TCP and datagram UDP listeners."""

from collections.abc import Iterator
from contextlib import contextmanager
import ipaddress
import socket

from network.errors import ConnectionTimeout, NetworkSocketError
from network.session import NetworkSession


@contextmanager
def tcp_listener(
    bind_address: str = "127.0.0.1", port: int = 0, timeout: float = 30.0
) -> Iterator[socket.socket]:
    """Bind a TCP listener configured for one accepted connection at a time."""
    address = str(ipaddress.IPv4Address(bind_address))
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((address, port))
        listener.listen(1)
        listener.settimeout(timeout)
    except OSError as exc:
        listener.close()
        raise NetworkSocketError(
            f"could not listen on {address}:{port}: {exc}"
        ) from exc
    try:
        yield listener
    finally:
        listener.close()


def accept_tcp_session(
    listener: socket.socket, receive_timeout: float | None = None
) -> NetworkSession:
    """Accept one TCP peer and return its connected stream session."""
    try:
        sock, address = listener.accept()
    except socket.timeout as exc:
        raise ConnectionTimeout("timed out waiting for a TCP client") from exc
    except OSError as exc:
        raise NetworkSocketError(f"TCP accept failed: {exc}") from exc
    try:
        sock.settimeout(
            listener.gettimeout() if receive_timeout is None else receive_timeout
        )
    except OSError as exc:
        sock.close()
        raise NetworkSocketError(f"could not configure accepted TCP socket: {exc}") from exc
    return NetworkSession(
        sock,
        "tcp",
        remote_endpoint=(str(address[0]), int(address[1])),
        connected=True,
    )


@contextmanager
def udp_listener(
    bind_address: str = "127.0.0.1", port: int = 0, timeout: float = 30.0
) -> Iterator[NetworkSession]:
    """Bind a UDP socket and yield a datagram session for one listener."""
    address = str(ipaddress.IPv4Address(bind_address))
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((address, port))
        sock.settimeout(timeout)
    except OSError as exc:
        sock.close()
        raise NetworkSocketError(
            f"could not bind UDP listener on {address}:{port}: {exc}"
        ) from exc
    session = NetworkSession(sock, "udp", connected=False)
    try:
        yield session
    finally:
        session.close()
