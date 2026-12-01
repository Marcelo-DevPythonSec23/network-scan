"""Data models and shared invariants for the local port knowledge base."""

import re
from dataclasses import dataclass
from typing import Literal


PortProtocol = Literal["tcp", "udp"]

# Single source of truth for profile names, shared by the CLI parser and the
# repository so the two layers cannot drift apart (VAL3H-003).
MAX_PROFILE_NAME_LENGTH = 64
PROFILE_NAME_PATTERN = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9_-]*[A-Za-z0-9])?")


@dataclass(frozen=True)
class PortEntry:
    port: int
    protocol: PortProtocol
    service: str
    description: str = ""
