"""SQLite storage and initialization for local port knowledge."""

import json
import logging
import os
import sqlite3
from pathlib import Path

logger = logging.getLogger(__name__)

# Schema version of the vulnerability intelligence base (AGENTS.md §3.1).
# Recorded in the metadata table so future migrations can be applied safely
# without destroying or overwriting existing databases.
VULN_SCHEMA_VERSION = 1


_VULN_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS vulnerabilities (
    cve_id TEXT PRIMARY KEY
        CHECK (cve_id GLOB 'CVE-[0-9][0-9][0-9][0-9]-[0-9][0-9][0-9][0-9]*'),
    name TEXT NOT NULL CHECK (length(trim(name)) > 0),
    description TEXT NOT NULL CHECK (length(trim(description)) > 0),
    published_date TEXT,
    updated_date TEXT,
    severity TEXT NOT NULL CHECK (
        severity IN ('critical', 'high', 'medium', 'low', 'info', 'unknown')
    ),
    cvss REAL CHECK (cvss IS NULL OR (cvss >= 0.0 AND cvss <= 10.0)),
    cvss_vector TEXT,
    cwe TEXT CHECK (cwe IS NULL OR cwe GLOB 'CWE-[0-9]*'),
    vendor TEXT NOT NULL CHECK (length(trim(vendor)) > 0),
    product TEXT NOT NULL CHECK (length(trim(product)) > 0),
    component TEXT NOT NULL DEFAULT '',
    impact TEXT NOT NULL CHECK (length(trim(impact)) > 0),
    remote_detection TEXT NOT NULL CHECK (
        remote_detection IN ('possible', 'not_detectable', 'inconclusive')
    ),
    exploitation_status TEXT NOT NULL CHECK (
        exploitation_status IN
            ('known_exploited', 'poc_available', 'none_observed', 'unknown')
    ),
    known_exploited INTEGER NOT NULL CHECK (known_exploited IN (0, 1)),
    source_kind TEXT NOT NULL CHECK (
        source_kind IN ('official', 'secondary', 'inferred', 'unverified')
    ),
    source_description TEXT NOT NULL CHECK (length(trim(source_description)) > 0),
    source_retrieved_at TEXT NOT NULL,
    inserted_at TEXT NOT NULL,
    last_validated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_vuln_severity ON vulnerabilities (severity);
CREATE INDEX IF NOT EXISTS idx_vuln_vendor_product
    ON vulnerabilities (vendor, product);
CREATE INDEX IF NOT EXISTS idx_vuln_known_exploited
    ON vulnerabilities (known_exploited);

CREATE TABLE IF NOT EXISTS vulnerability_references (
    cve_id TEXT NOT NULL REFERENCES vulnerabilities(cve_id) ON DELETE CASCADE,
    url TEXT NOT NULL CHECK (url GLOB 'http://*' OR url GLOB 'https://*'),
    kind TEXT NOT NULL CHECK (
        kind IN ('cve', 'advisory', 'patch', 'documentation', 'other')
    ),
    label TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (cve_id, url)
);

CREATE TABLE IF NOT EXISTS vulnerability_affected_versions (
    cve_id TEXT NOT NULL REFERENCES vulnerabilities(cve_id) ON DELETE CASCADE,
    vendor TEXT NOT NULL,
    product TEXT NOT NULL,
    component TEXT NOT NULL DEFAULT '',
    version_spec TEXT NOT NULL,
    context TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (cve_id, vendor, product, component, version_spec)
);

CREATE TABLE IF NOT EXISTS vulnerability_fixed_versions (
    cve_id TEXT NOT NULL REFERENCES vulnerabilities(cve_id) ON DELETE CASCADE,
    vendor TEXT NOT NULL,
    product TEXT NOT NULL,
    component TEXT NOT NULL DEFAULT '',
    version_spec TEXT NOT NULL,
    backport_note TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (cve_id, vendor, product, component, version_spec)
);

CREATE TABLE IF NOT EXISTS vulnerability_conditions (
    cve_id TEXT NOT NULL REFERENCES vulnerabilities(cve_id) ON DELETE CASCADE,
    description TEXT NOT NULL CHECK (length(trim(description)) > 0),
    requires_authenticated_access INTEGER NOT NULL
        CHECK (requires_authenticated_access IN (0, 1)),
    requires_specific_config INTEGER NOT NULL
        CHECK (requires_specific_config IN (0, 1)),
    config_example TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (cve_id, description)
);

CREATE TABLE IF NOT EXISTS vulnerability_detection_methods (
    cve_id TEXT NOT NULL REFERENCES vulnerabilities(cve_id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    description TEXT NOT NULL CHECK (length(trim(description)) > 0),
    remote_detection TEXT NOT NULL CHECK (
        remote_detection IN ('possible', 'not_detectable', 'inconclusive')
    ),
    requires_authenticated_inventory INTEGER NOT NULL
        CHECK (requires_authenticated_inventory IN (0, 1)),
    requires_lab_validation INTEGER NOT NULL
        CHECK (requires_lab_validation IN (0, 1)),
    PRIMARY KEY (cve_id, name)
);

CREATE TABLE IF NOT EXISTS vulnerability_categories (
    cve_id TEXT NOT NULL REFERENCES vulnerabilities(cve_id) ON DELETE CASCADE,
    category TEXT NOT NULL CHECK (length(trim(category)) > 0),
    PRIMARY KEY (cve_id, category)
);

CREATE TABLE IF NOT EXISTS vulnerability_protocols (
    cve_id TEXT NOT NULL REFERENCES vulnerabilities(cve_id) ON DELETE CASCADE,
    protocol TEXT NOT NULL CHECK (length(trim(protocol)) > 0),
    PRIMARY KEY (cve_id, protocol)
);

CREATE TABLE IF NOT EXISTS vulnerability_limitations (
    cve_id TEXT NOT NULL REFERENCES vulnerabilities(cve_id) ON DELETE CASCADE,
    limitation TEXT NOT NULL CHECK (length(trim(limitation)) > 0),
    PRIMARY KEY (cve_id, limitation)
);

CREATE TABLE IF NOT EXISTS vulnerability_preconditions (
    cve_id TEXT NOT NULL REFERENCES vulnerabilities(cve_id) ON DELETE CASCADE,
    precondition TEXT NOT NULL CHECK (length(trim(precondition)) > 0),
    PRIMARY KEY (cve_id, precondition)
);

CREATE TABLE IF NOT EXISTS schema_metadata (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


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
        self._initialize_vulnerability_schema()
        self._seed_profiles()
        logger.info("local port knowledge database ready")

    def _initialize_vulnerability_schema(self) -> None:
        """Create the vulnerability intelligence tables if absent.

        Uses CREATE TABLE IF NOT EXISTS only: an existing database is never
        dropped or overwritten (AGENTS.md §3.1 "nao destrua ou sobrescreva
        bancos existentes durante migracoes"). The schema version is recorded
        in schema_metadata so future migrations can compare before altering.
        """
        self.connection.executescript(_VULN_SCHEMA_SQL)
        self.connection.execute(
            """INSERT OR IGNORE INTO schema_metadata (key, value)
               VALUES ('vuln_schema_version', ?)""",
            (str(VULN_SCHEMA_VERSION),),
        )
        logger.info(
            "vulnerability intelligence schema ready (version %s)",
            VULN_SCHEMA_VERSION,
        )

    def vulnerability_schema_version(self) -> int | None:
        row = self.connection.execute(
            "SELECT value FROM schema_metadata WHERE key = 'vuln_schema_version'"
        ).fetchone()
        return int(row[0]) if row else None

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
