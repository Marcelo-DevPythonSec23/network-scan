"""State and byte operations for an established TCP or UDP session."""

import errno
import socket
from typing import Literal

from network.errors import (
    NetworkSocketError,
    PeerUnavailableError,
    ReceiveTimeout,
    SendTimeout,
    SessionClosedError,
)


Transport = Literal["tcp", "udp"]
Endpoint = tuple[str, int]


class NetworkSession:
    """Wrap a connected TCP/UDP socket or a bound UDP listener.

    TCP operations use a byte stream. Each UDP ``send``/``receive`` handles
    one datagram. A bound UDP listener uses ``receive_datagram`` and
    ``send_datagram`` so the peer address remains explicit.
    """

    def __init__(
        self,
        sock: socket.socket,
        transport: Transport,
        *,
        remote_endpoint: Endpoint | None = None,
        connected: bool = True,
    ) -> None:
        self._socket = sock
        self.transport = transport
        self.remote_endpoint = remote_endpoint
        self.connected = connected
        self._closed = False
        try:
            local = sock.getsockname()
        except OSError:
            local = ("0.0.0.0", 0)
        if isinstance(local, tuple) and len(local) >= 2:
            self.local_endpoint = (str(local[0]), int(local[1]))
        else:
            # Also permits socketpair-backed unit tests and future transports.
            self.local_endpoint = (str(local), 0)

    @property
    def closed(self) -> bool:
        """Whether this session has been closed locally."""
        return self._closed

    def fileno(self) -> int:
        """Return the socket descriptor for selector-based I/O."""
        self._ensure_open()
        return self._socket.fileno()

    def set_timeout(self, timeout: float) -> None:
        """Set the per-operation socket timeout for the established session."""
        self._ensure_open()
        try:
            self._socket.settimeout(timeout)
        except OSError as exc:
            raise NetworkSocketError(f"could not set socket timeout: {exc}") from exc

    def send(self, data: bytes) -> None:
        """Send bytes on a connected peer; UDP sends exactly one datagram."""
        self._ensure_open()
        if not isinstance(data, bytes):
            raise TypeError("network session data must be bytes")
        if self.transport == "udp" and not self.connected:
            if self.remote_endpoint is None:
                raise PeerUnavailableError("no UDP peer has sent a datagram yet")
            self.send_datagram(data, self.remote_endpoint)
            return
        try:
            if self.transport == "tcp":
                self._socket.sendall(data)
            else:
                self._socket.send(data)
        except socket.timeout as exc:
            raise SendTimeout("socket send timed out") from exc
        except OSError as exc:
            raise NetworkSocketError(f"socket send failed: {exc}") from exc

    def receive(self, max_bytes: int = 4096) -> bytes:
        """Receive stream bytes (TCP) or one datagram (connected UDP)."""
        self._ensure_open()
        if max_bytes <= 0:
            raise ValueError("max_bytes must be greater than zero")
        if not self.connected:
            raise PeerUnavailableError(
                "use receive_datagram() with an unconnected UDP listener"
            )
        try:
            return self._socket.recv(max_bytes)
        except socket.timeout as exc:
            raise ReceiveTimeout("socket receive timed out") from exc
        except OSError as exc:
            raise NetworkSocketError(f"socket receive failed: {exc}") from exc

    def receive_datagram(self, max_bytes: int = 4096) -> tuple[bytes, Endpoint]:
        """Receive one UDP datagram and remember its sender as the reply peer."""
        self._ensure_open()
        if max_bytes <= 0:
            raise ValueError("max_bytes must be greater than zero")
        if self.transport != "udp":
            raise NetworkSocketError("receive_datagram() is only valid for UDP")
        try:
            data, address = self._socket.recvfrom(max_bytes)
        except socket.timeout as exc:
            raise ReceiveTimeout("UDP receive timed out") from exc
        except OSError as exc:
            raise NetworkSocketError(f"UDP receive failed: {exc}") from exc
        peer = (str(address[0]), int(address[1]))
        self.remote_endpoint = peer
        return data, peer

    def send_datagram(self, data: bytes, endpoint: Endpoint | None = None) -> None:
        """Send one UDP datagram to an explicit or most recently seen peer."""
        self._ensure_open()
        if self.transport != "udp":
            raise NetworkSocketError("send_datagram() is only valid for UDP")
        if not isinstance(data, bytes):
            raise TypeError("network session data must be bytes")
        destination = endpoint or self.remote_endpoint
        if destination is None:
            raise PeerUnavailableError("no UDP peer has sent a datagram yet")
        try:
            self._socket.sendto(data, destination)
        except socket.timeout as exc:
            raise SendTimeout("UDP send timed out") from exc
        except OSError as exc:
            raise NetworkSocketError(f"UDP send failed: {exc}") from exc

    def shutdown_write(self) -> None:
        """Half-close the TCP sending side; not defined for UDP."""
        self._ensure_open()
        if self.transport != "tcp":
            raise NetworkSocketError("shutdown_write() is only valid for TCP")
        try:
            self._socket.shutdown(socket.SHUT_WR)
        except OSError as exc:
            if exc.errno in {errno.ENOTCONN, errno.ECONNRESET, errno.EPIPE}:
                return
            raise NetworkSocketError(f"TCP write shutdown failed: {exc}") from exc

    def close(self) -> None:
        """Close the session. Repeated calls are harmless."""
        if self._closed:
            return
        self._closed = True
        if self.transport == "tcp":
            try:
                self._socket.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        self._socket.close()

    def _ensure_open(self) -> None:
        if self._closed:
            raise SessionClosedError("network session is closed")

    def __enter__(self) -> "NetworkSession":
        self._ensure_open()
        return self

    def __exit__(self, *_exc_info: object) -> None:
        self.close()
