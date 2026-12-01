"""Queries and transactional updates for port knowledge."""

import sqlite3
from datetime import datetime, timezone

from knowledge.database import KnowledgeDatabase, builtin_profile_names
from knowledge.models import (
    MAX_PROFILE_NAME_LENGTH,
    PROFILE_NAME_PATTERN,
    PortEntry,
    PortProtocol,
)


class ProfileNotFoundError(LookupError):
    """Raised when a profile operation references a profile that does not exist."""


class BuiltinProfileError(PermissionError):
    """Raised when an operation would delete a profile shipped with the app."""


def _validate_profile_name(name: str) -> None:
    """Apply the same name invariant at the data layer and in the CLI (SEC3-002)."""
    if (
        not isinstance(name, str)
        or not 1 <= len(name) <= MAX_PROFILE_NAME_LENGTH
        or not PROFILE_NAME_PATTERN.fullmatch(name)
    ):
        raise ValueError(
            "profile name must start and end with a letter or digit, contain only "
            "letters, digits, '_' or '-', and be at most "
            f"{MAX_PROFILE_NAME_LENGTH} characters"
        )


def _validate_port(port: int) -> None:
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError(f"port must be between 1 and 65535: {port!r}")


class PortRepository:
    """Expose profile lookups and port metadata without leaking SQL to callers."""

    def __init__(self, database: KnowledgeDatabase) -> None:
        self.database = database

    def get_profiles(self) -> tuple[str, ...]:
        rows = self.database.connection.execute(
            "SELECT name FROM profiles ORDER BY name"
        )
        return tuple(row[0] for row in rows)

    def profile_exists(self, profile: str) -> bool:
        _validate_profile_name(profile)
        row = self.database.connection.execute(
            "SELECT 1 FROM profiles WHERE name = ?", (profile,)
        ).fetchone()
        return row is not None

    def create_profile(self, name: str) -> bool:
        """Create an empty profile; return False when it already exists."""
        _validate_profile_name(name)
        try:
            with self.database.connection:
                self.database.connection.execute(
                    "INSERT INTO profiles (name) VALUES (?)", (name,)
                )
        except sqlite3.IntegrityError:
            return False
        return True

    def delete_profile(self, name: str) -> bool:
        """Delete a profile and its port associations; return False if absent.

        Built-in profiles are protected at the data layer, so callers other than
        the CLI cannot remove a profile that would be silently re-seeded.
        """
        _validate_profile_name(name)
        if name in builtin_profile_names():
            raise BuiltinProfileError(name)
        with self.database.connection:
            cursor = self.database.connection.execute(
                "DELETE FROM profiles WHERE name = ?", (name,)
            )
        return cursor.rowcount > 0

    def add_profile_port(
        self, profile: str, protocol: PortProtocol, port: int
    ) -> bool:
        """Add a port to a profile; return False when the port is already there."""
        _validate_profile_name(profile)
        if protocol not in {"tcp", "udp"}:
            raise ValueError(f"unsupported protocol: {protocol}")
        _validate_port(port)
        with self.database.connection:
            if not self.profile_exists(profile):
                raise ProfileNotFoundError(profile)
            try:
                self.database.connection.execute(
                    """INSERT INTO profile_ports (profile, protocol, port)
                       VALUES (?, ?, ?)""",
                    (profile, protocol, port),
                )
            except sqlite3.IntegrityError:
                # A foreign-key failure can only mean the profile disappeared
                # between the check and the insert; report it as such (VAL3-002).
                if not self.profile_exists(profile):
                    raise ProfileNotFoundError(profile)
                return False
        return True

    def remove_profile_port(
        self, profile: str, protocol: PortProtocol, port: int
    ) -> bool:
        """Remove a port from a profile; return False when it is not present."""
        _validate_profile_name(profile)
        if protocol not in {"tcp", "udp"}:
            raise ValueError(f"unsupported protocol: {protocol}")
        _validate_port(port)
        with self.database.connection:
            if not self.profile_exists(profile):
                raise ProfileNotFoundError(profile)
            cursor = self.database.connection.execute(
                """DELETE FROM profile_ports
                   WHERE profile = ? AND protocol = ? AND port = ?""",
                (profile, protocol, port),
            )
            return cursor.rowcount > 0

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
