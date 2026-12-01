"""SQLite storage and initialization for local port knowledge."""

import json
import logging
import os
import sqlite3
from pathlib import Path

logger = logging.getLogger(__name__)


def _validate_profile_data(profiles: object) -> dict[str, dict[str, list[int]]]:
    """Validate the bundled profile definition before it reaches the database."""
    if not isinstance(profiles, dict):
        raise ValueError("profiles.json must contain an object of profiles")
    validated: dict[str, dict[str, list[int]]] = {}
    for profile, protocols in profiles.items():
        if not isinstance(profile, str) or not profile.strip():
            raise ValueError("profile names must be non-empty strings")
        if not isinstance(protocols, dict):
            raise ValueError(f"invalid protocol map for profile {profile}")
        validated_protocols: dict[str, list[int]] = {}
        for protocol, ports in protocols.items():
            if protocol not in {"tcp", "udp"} or not isinstance(ports, list):
                raise ValueError(f"invalid port list for profile {profile}")
            validated_ports: list[int] = []
            for port in ports:
                if (
                    isinstance(port, bool)
                    or not isinstance(port, int)
                    or not 1 <= port <= 65535
                ):
                    raise ValueError(f"invalid port in profile {profile}: {port!r}")
                validated_ports.append(port)
            validated_protocols[protocol] = validated_ports
        validated[profile] = validated_protocols
    return validated


def _load_builtin_profiles() -> dict[str, dict[str, list[int]]]:
    profiles_path = Path(__file__).with_name("profiles.json")
    return _validate_profile_data(
        json.loads(profiles_path.read_text(encoding="utf-8"))
    )


def builtin_profile_names() -> tuple[str, ...]:
    """Return the profile names shipped with the application, sorted."""
    return tuple(sorted(_load_builtin_profiles()))


def _reject_percent_encoded_separators(override: str) -> None:
    """Reject URL-encoded traversal sequences in the override (SEC-015).

    Sequences such as ``..%2f`` (a percent-encoded ``../``) or ``..%5c`` are
    not understood by the Unix filesystem, but accepting them means the input
    validation disagrees with the path semantic other consumers may apply.
    """
    lowered = override.lower()
    if "%2f" in lowered or "%5c" in lowered:
        raise ValueError(
            "NETWORK_SCANNER_DB_PATH must not contain URL-encoded path "
            "separators ('%2f' or '%5c')"
        )


def _reject_symlinked_override(path: Path) -> None:
    """Reject overrides that resolve through a symbolic link (SEC-014).

    Only the final path component and its immediate parent directory are
    inspected, with ``os.path.islink``/``os.path.lexists``. Resolving the whole
    path with ``realpath`` would reject legitimate overrides on systems where a
    system prefix is itself a symlink (e.g. ``/tmp`` or ``/var`` on macOS).

    Confining the override to a base directory such as ``~/.network-scanner/``
    is a deliberate behavior change for legitimate absolute-path overrides and
    is intentionally left for explicit human approval; it is not implemented
    here.
    """
    if os.path.islink(path):
        raise ValueError("NETWORK_SCANNER_DB_PATH must not be a symbolic link")
    parent = path.parent
    if os.path.lexists(parent) and os.path.islink(parent):
        raise ValueError(
            "NETWORK_SCANNER_DB_PATH must not reside in a symbolic-linked "
            "directory"
        )


def default_database_path() -> Path:
    """Return the per-user database path; allow an override for operations/tests.

    The override is validated lexically (``..`` components), against
    percent-encoded separators and against symlink redirection of the database
    file or of its immediate parent directory. Full confinement of the override
    to a single base directory is reserved for human approval; see
    ``_reject_symlinked_override``.
    """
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
        _reject_percent_encoded_separators(override)
        _reject_symlinked_override(expanded_path)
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
        """Add bundled profiles that do not exist yet, never overwriting user edits.

        Seeding runs per profile: an existing profile (including a built-in one the
        user has edited) is left untouched, while a newly introduced bundled
        profile is added on the next open. This keeps edits made with the
        ``profiles`` command from being resurrected on every connection.
        """
        profiles = _load_builtin_profiles()
        with self.connection:
            for profile, protocols in profiles.items():
                # INSERT OR IGNORE is atomic, unlike a SELECT-then-INSERT that
                # another writer could invalidate in between (SEC3-003).
                cursor = self.connection.execute(
                    "INSERT OR IGNORE INTO profiles (name) VALUES (?)", (profile,)
                )
                if cursor.rowcount == 0:
                    continue
                port_records = [
                    (profile, protocol, port)
                    for protocol, ports in protocols.items()
                    for port in ports
                ]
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
