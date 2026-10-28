"""Data models used by the local port knowledge base."""

from dataclasses import dataclass
from typing import Literal


PortProtocol = Literal["tcp", "udp"]


@dataclass(frozen=True)
class PortEntry:
    port: int
    protocol: PortProtocol
    service: str
    description: str = ""
