"""Expected failures exposed by the network communication layer."""


class NetworkError(Exception):
    """Base class for expected network communication failures."""


class ConnectionTimeout(NetworkError):
    """A TCP connection or listener accept operation timed out."""


class ReceiveTimeout(NetworkError):
    """No socket activity arrived within the configured receive timeout."""


class SendTimeout(NetworkError):
    """A socket send operation timed out."""


class NetworkSocketError(NetworkError):
    """An expected socket operation failed."""


class SessionClosedError(NetworkError):
    """An operation was attempted on a closed session."""


class PeerUnavailableError(NetworkError):
    """A UDP listener has not received a datagram to reply to yet."""


class InteractiveIOError(NetworkError):
    """The platform or supplied standard streams cannot be selected."""
