"""Shared result format returned by protocol probes."""

from dataclasses import dataclass
from typing import Literal


PortState = Literal["open", "closed", "open|filtered", "unknown"]
Protocol = Literal["tcp", "udp"]
ScanReason = Literal["timeout", "connection_reset", "socket_error"]


@dataclass(frozen=True)
class ScanResult:
    """Observed probe state plus an optional reason and diagnostic detail.

    ``reason`` is a stable category, while ``detail`` may contain the
    exception class and message. A reason may accompany ``open|filtered`` for
    a UDP timeout; it never replaces the port state.
    """

    host: str
    port: int
    protocol: Protocol
    state: PortState
    detail: str | None = None
    target: str | None = None
    reason: ScanReason | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.host, str) or not self.host.strip():
            raise ValueError("host cannot be empty")
        if (
            isinstance(self.port, bool)
            or not isinstance(self.port, int)
            or not 1 <= self.port <= 65535
        ):
            raise ValueError(f"port must be between 1 and 65535: {self.port!r}")
        if self.protocol not in {"tcp", "udp"}:
            raise ValueError(f"unsupported protocol: {self.protocol}")
        if self.state not in {"open", "closed", "open|filtered", "unknown"}:
            raise ValueError(f"unsupported port state: {self.state}")
        if self.reason not in {None, "timeout", "connection_reset", "socket_error"}:
            raise ValueError(f"unsupported scan reason: {self.reason}")
