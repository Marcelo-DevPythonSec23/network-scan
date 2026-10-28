"""Queries and transactional updates for port knowledge."""

import sqlite3
from datetime import datetime, timezone

from knowledge.database import KnowledgeDatabase
from knowledge.models import PortEntry, PortProtocol


class PortRepository:
    """Expose profile lookups and port metadata without leaking SQL to callers."""

    def __init__(self, database: KnowledgeDatabase) -> None:
        self.database = database

    def get_profiles(self) -> tuple[str, ...]:
        rows = self.database.connection.execute(
            "SELECT name FROM profiles ORDER BY name"
        )
        return tuple(row[0] for row in rows)

    def get_ports(self, profile: str, protocol: PortProtocol) -> tuple[int, ...]:
        if protocol not in {"tcp", "udp"}:
            raise ValueError(f"unsupported protocol: {protocol}")
        rows = self.database.connection.execute(
            """SELECT port FROM profile_ports
               WHERE profile = ? AND protocol = ? ORDER BY port""",
            (profile, protocol),
        )
        return tuple(row[0] for row in rows)

    def get_port_knowledge(
        self, port: int, protocol: PortProtocol
    ) -> tuple[PortEntry, ...]:
        if protocol not in {"tcp", "udp"}:
            raise ValueError(f"unsupported protocol: {protocol}")
        rows = self.database.connection.execute(
            """SELECT port, protocol, service, description FROM ports
               WHERE port = ? AND protocol = ? ORDER BY service""",
            (port, protocol),
        )
        return tuple(PortEntry(*row) for row in rows)

    def replace_iana_entries(self, entries: tuple[PortEntry, ...]) -> int:
        """Replace only IANA-sourced rows atomically; keep profiles and other data."""
        if not entries:
            raise ValueError("refusing to replace IANA data with an empty dataset")

        updated_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
        connection = self.database.connection
        with connection:
            connection.execute("DELETE FROM ports WHERE source = ?", ("iana",))
            connection.executemany(
                """INSERT INTO ports
                   (port, protocol, service, description, source, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (
                    (
                        entry.port,
                        entry.protocol,
                        entry.service,
                        entry.description,
                        "iana",
                        updated_at,
                    )
                    for entry in entries
                ),
            )
        return len(entries)
