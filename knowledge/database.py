"""SQLite storage and initialization for local port knowledge."""

import json
import logging
import os
import sqlite3
from pathlib import Path

logger = logging.getLogger(__name__)


def default_database_path() -> Path:
    """Return the per-user database path; allow an override for operations/tests."""
    override = os.environ.get("NETWORK_SCANNER_DB_PATH")
    if override:
        raw_path = Path(override)
        expanded_path = raw_path.expanduser()
        normalized_path = Path(os.path.normpath(expanded_path))
        if any(
            ".." in candidate.parts
            for candidate in (raw_path, expanded_path, normalized_path)
        ):
            raise ValueError(
                "NETWORK_SCANNER_DB_PATH must not contain '..' path components"
            )
        return expanded_path
    return Path.home() / ".network-scanner" / "knowledge.sqlite3"


class KnowledgeDatabase:
    """Own the SQLite connection and ensure schema/profile data exist."""

    def __init__(self, path: str | Path | None = None) -> None:
        selected_path = default_database_path() if path is None else path
        self.path = str(selected_path)
        if self.path != ":memory:":
            Path(self.path).expanduser().parent.mkdir(parents=True, exist_ok=True)
            self.path = str(Path(self.path).expanduser())
            # Create the database atomically with owner-only permissions instead
            # of letting SQLite apply the process umask to its default 0666 mode.
            descriptor = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)
            os.close(descriptor)

        self.connection = sqlite3.connect(self.path)
        self.connection.execute("PRAGMA foreign_keys = ON")
        self._initialize()

    def _initialize(self) -> None:
        self.connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS ports (
                port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
                protocol TEXT NOT NULL CHECK (protocol IN ('tcp', 'udp')),
                service TEXT NOT NULL CHECK (length(trim(service)) > 0),
                description TEXT NOT NULL DEFAULT '',
                source TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (port, protocol, service, source)
            );
            CREATE TABLE IF NOT EXISTS profiles (
                name TEXT PRIMARY KEY CHECK (length(trim(name)) > 0)
            );
            CREATE TABLE IF NOT EXISTS profile_ports (
                profile TEXT NOT NULL REFERENCES profiles(name) ON DELETE CASCADE,
                protocol TEXT NOT NULL CHECK (protocol IN ('tcp', 'udp')),
                port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
                PRIMARY KEY (profile, protocol, port)
            );
            """
        )
        self._seed_profiles()
        logger.info("local port knowledge database ready")

    def _seed_profiles(self) -> None:
        profiles_path = Path(__file__).with_name("profiles.json")
        profiles = json.loads(profiles_path.read_text(encoding="utf-8"))
        profile_records = []
        port_records = []
        for profile, protocols in profiles.items():
            if not isinstance(profile, str) or not profile.strip():
                raise ValueError("profile names must be non-empty strings")
            profile_records.append((profile,))
            for protocol, ports in protocols.items():
                if protocol not in {"tcp", "udp"} or not isinstance(ports, list):
                    raise ValueError(f"invalid port list for profile {profile}")
                for port in ports:
                    if (
                        isinstance(port, bool)
                        or not isinstance(port, int)
                        or not 1 <= port <= 65535
                    ):
                        raise ValueError(f"invalid port in profile {profile}: {port!r}")
                    port_records.append((profile, protocol, port))
        with self.connection:
            self.connection.executemany(
                "INSERT OR IGNORE INTO profiles (name) VALUES (?)", profile_records
            )
            self.connection.executemany(
                """INSERT OR IGNORE INTO profile_ports
                   (profile, protocol, port) VALUES (?, ?, ?)""",
                port_records,
            )

    def close(self) -> None:
        self.connection.close()

    def __enter__(self) -> "KnowledgeDatabase":
        return self

    def __exit__(self, *_exc_info: object) -> None:
        self.close()
