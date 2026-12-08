"""Modelo de ativo de rede (host, serviço, dispositivo)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone


@dataclass(frozen=True)
class Asset:
    """Um ativo de rede identificado (host, serviço, dispositivo).

    Um ativo é a entidade central da topologia: um endereço IPv4 resolvido,
    possivelmente associado a um hostname, a um sistema operacional
    suspeito e a um ou mais serviços observados.
    """

    asset_id: str
    address: str
    hostname: str | None = None
    os_family: str | None = None
    os_name: str | None = None
    os_confidence: float | None = None
    first_seen: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    last_seen: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    tags: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.asset_id, str) or not self.asset_id.strip():
            raise ValueError("asset_id cannot be empty")
        if not isinstance(self.address, str) or not self.address.strip():
            raise ValueError("address cannot be empty")
        if self.hostname is not None and (
            not isinstance(self.hostname, str) or not self.hostname.strip()
        ):
            raise ValueError("hostname must be a non-empty string or None")
        if self.os_confidence is not None and (
            isinstance(self.os_confidence, bool)
            or not isinstance(self.os_confidence, (int, float))
            or not 0.0 <= self.os_confidence <= 1.0
        ):
            raise ValueError("os_confidence must be a number between 0 and 1")
        object.__setattr__(self, "tags", tuple(self.tags))
