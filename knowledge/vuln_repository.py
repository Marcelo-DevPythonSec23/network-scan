"""Repository for the network vulnerability intelligence base.

All queries use bound parameters (no string interpolation of user input) to
prevent SQL injection (AGENTS.md §4.3). Records are only accepted when they
carry at least one traceable reference and valid invariants (§3.3): the
absence of an optional field is never filled with a guess.
"""

from __future__ import annotations

import sqlite3
from typing import Literal, Sequence

from knowledge.database import KnowledgeDatabase
from knowledge.vuln_models import (
    REMOTE_DETECTIONS,
    SEVERITIES,
    VERIFICATION_STATUSES,
    AffectedProduct,
    AffectedVersion,
    DetectionMethod,
    FixedVersion,
    Vulnerability,
    VulnerabilityCondition,
    VulnerabilityReference,
    VulnerabilitySource,
)
from knowledge.vuln_models import (
    EXPLOITATION_STATUSES,
)


class VulnerabilityValidationError(ValueError):
    """Raised when a vulnerability record violates the data invariants."""


class VulnerabilityNotFoundError(LookupError):
    """Raised when a requested CVE is not present in the base."""


SortOrder = Literal["cve", "severity", "published_date", "cvss"]

_SEVERITY_RANK = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
    "unknown": 5,
}


class VulnerabilityRepository:
    """Persist and query the vulnerability intelligence base."""

    def __init__(self, database: KnowledgeDatabase) -> None:
        self.database = database

    # ------------------------------------------------------------------
    # Persistência
    # ------------------------------------------------------------------

    def save_vulnerability(self, vulnerability: Vulnerability) -> None:
        """Insert or replace a vulnerability record idempotently.

        Re-running the initial base load must not duplicate records
        (AGENTS.md §5). Child rows are replaced inside the same transaction
        so a failure cannot leave an orphaned CVE.
        """
        if not isinstance(vulnerability, Vulnerability):
            raise TypeError("vulnerability must be a Vulnerability instance")

        source = vulnerability.source
        connection = self.database.connection
        try:
            with connection:
                connection.execute(
                    """INSERT OR REPLACE INTO vulnerabilities (
                        cve_id, name, description, published_date, updated_date,
                        severity, cvss, cvss_vector, cwe, vendor, product,
                        component, impact, remote_detection, exploitation_status,
                        known_exploited, source_kind, source_description,
                        source_retrieved_at, inserted_at, last_validated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        vulnerability.cve_id,
                        vulnerability.name,
                        vulnerability.description,
                        vulnerability.published_date,
                        vulnerability.updated_date,
                        vulnerability.severity,
                        vulnerability.cvss,
                        vulnerability.cvss_vector,
                        vulnerability.cwe,
                        vulnerability.vendor,
                        vulnerability.product,
                        vulnerability.component,
                        vulnerability.impact,
                        vulnerability.remote_detection,
                        vulnerability.exploitation_status,
                        1 if vulnerability.known_exploited else 0,
                        source.kind,
                        source.description,
                        source.retrieved_at,
                        vulnerability.inserted_at,
                        vulnerability.last_validated_at,
                    ),
                )
                self._replace_children(vulnerability)
        except sqlite3.IntegrityError as exc:
            raise VulnerabilityValidationError(
                f"invalid vulnerability record {vulnerability.cve_id}: {exc}"
            ) from exc

    def _replace_children(self, vulnerability: Vulnerability) -> None:
        """Replace child rows of a CVE inside the current transaction."""
        connection = self.database.connection
        cve_id = vulnerability.cve_id
        tables = (
            "vulnerability_references",
            "vulnerability_affected_versions",
            "vulnerability_fixed_versions",
            "vulnerability_conditions",
            "vulnerability_detection_methods",
            "vulnerability_categories",
            "vulnerability_protocols",
            "vulnerability_limitations",
        )
        for table in tables:
            connection.execute(f"DELETE FROM {table} WHERE cve_id = ?", (cve_id,))

        connection.executemany(
            """INSERT OR IGNORE INTO vulnerability_references
               (cve_id, url, kind, label) VALUES (?, ?, ?, ?)""",
            [
                (cve_id, ref.url, ref.kind, ref.label)
                for ref in vulnerability.references
            ],
        )
        connection.executemany(
            """INSERT OR IGNORE INTO vulnerability_affected_versions
               (cve_id, vendor, product, component, version_spec, context)
               VALUES (?, ?, ?, ?, ?, ?)""",
            [
                (cve_id, v.product.vendor, v.product.product,
                 v.product.component, v.version_spec, v.context)
                for v in vulnerability.affected_versions
            ],
        )
        connection.executemany(
            """INSERT OR IGNORE INTO vulnerability_fixed_versions
               (cve_id, vendor, product, component, version_spec, backport_note)
               VALUES (?, ?, ?, ?, ?, ?)""",
            [
                (cve_id, v.product.vendor, v.product.product,
                 v.product.component, v.version_spec, v.backport_note)
                for v in vulnerability.fixed_versions
            ],
        )
        connection.executemany(
            """INSERT OR IGNORE INTO vulnerability_conditions
               (cve_id, description, requires_authenticated_access,
                requires_specific_config, config_example)
               VALUES (?, ?, ?, ?, ?)""",
            [
                (cve_id, c.description,
                 1 if c.requires_authenticated_access else 0,
                 1 if c.requires_specific_config else 0,
                 c.config_example)
                for c in vulnerability.conditions
            ],
        )
        connection.executemany(
            """INSERT OR IGNORE INTO vulnerability_detection_methods
               (cve_id, name, description, remote_detection,
                requires_authenticated_inventory, requires_lab_validation)
               VALUES (?, ?, ?, ?, ?, ?)""",
            [
                (cve_id, m.name, m.description, m.remote_detection,
                 1 if m.requires_authenticated_inventory else 0,
                 1 if m.requires_lab_validation else 0)
                for m in vulnerability.detection_methods
            ],
        )
        for table, column, values in (
            ("vulnerability_categories", "category", vulnerability.categories),
            ("vulnerability_protocols", "protocol", vulnerability.protocols),
            ("vulnerability_limitations", "limitation", vulnerability.limitations),
        ):
            connection.executemany(
                f"INSERT OR IGNORE INTO {table} (cve_id, {column}) VALUES (?, ?)",
                [(cve_id, value) for value in values],
            )

    def count(self) -> int:
        row = self.database.connection.execute(
            "SELECT COUNT(*) FROM vulnerabilities"
        ).fetchone()
        return int(row[0])

    def exists(self, cve_id: str) -> bool:
        row = self.database.connection.execute(
            "SELECT 1 FROM vulnerabilities WHERE cve_id = ?", (cve_id,)
        ).fetchone()
        return row is not None

    # ------------------------------------------------------------------
    # Consultas
    # ------------------------------------------------------------------

    def list_vulnerabilities(
        self,
        limit: int = 20,
        offset: int = 0,
        sort: SortOrder = "cve",
    ) -> list[dict]:
        """List stored CVEs with pagination (never loads the whole base)."""
        if not 1 <= limit <= 100:
            raise ValueError("limit must be between 1 and 100")
        if offset < 0:
            raise ValueError("offset must be non-negative")
        order = {
            "cve": "cve_id ASC",
            "severity": (
                "CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 "
                "WHEN 'medium' THEN 2 WHEN 'low' THEN 3 WHEN 'info' THEN 4 "
                "ELSE 5 END ASC"
            ),
            "published_date": "published_date DESC",
            "cvss": "cvss DESC",
        }[sort]
        rows = self.database.connection.execute(
            f"""SELECT cve_id, name, severity, product, vendor,
                       (SELECT GROUP_CONCAT(category, ',')
                          FROM vulnerability_categories c
                         WHERE c.cve_id = v.cve_id) AS categories,
                       substr(COALESCE(published_date, ''), 1, 4) AS year,
                       source_kind
                  FROM vulnerabilities v
                 ORDER BY {order}
                 LIMIT ? OFFSET ?""",
            (limit, offset),
        ).fetchall()
        return [
            {
                "cve_id": row[0],
                "name": row[1],
                "severity": row[2],
                "product": row[3],
                "vendor": row[4],
                "categories": (row[5] or "").split(",") if row[5] else [],
                "year": row[6] or None,
                "verification_status": row[7],
            }
            for row in rows
        ]

    def get_vulnerability(self, cve_id: str) -> dict:
        """Return one CVE with all its child records, or raise."""
        row = self.database.connection.execute(
            """SELECT cve_id, name, description, published_date, updated_date,
                      severity, cvss, cvss_vector, cwe, vendor, product,
                      component, impact, remote_detection, exploitation_status,
                      known_exploited, source_kind, source_description,
                      source_retrieved_at, inserted_at, last_validated_at
                 FROM vulnerabilities WHERE cve_id = ?""",
            (cve_id,),
        ).fetchone()
        if row is None:
            raise VulnerabilityNotFoundError(f"CVE {cve_id} not found in the base")

        def _many(sql: str) -> list[str]:
            return [
                item[0]
                for item in self.database.connection.execute(
                    sql, (cve_id,)
                ).fetchall()
            ]

        affected = self.database.connection.execute(
            """SELECT vendor, product, component, version_spec, context
                 FROM vulnerability_affected_versions WHERE cve_id = ?
                 ORDER BY version_spec""",
            (cve_id,),
        ).fetchall()
        fixed = self.database.connection.execute(
            """SELECT vendor, product, component, version_spec, backport_note
                 FROM vulnerability_fixed_versions WHERE cve_id = ?
                 ORDER BY version_spec""",
            (cve_id,),
        ).fetchall()
        conditions = self.database.connection.execute(
            """SELECT description, requires_authenticated_access,
                      requires_specific_config, config_example
                 FROM vulnerability_conditions WHERE cve_id = ?
                 ORDER BY description""",
            (cve_id,),
        ).fetchall()
        methods = self.database.connection.execute(
            """SELECT name, description, remote_detection,
                      requires_authenticated_inventory, requires_lab_validation
                 FROM vulnerability_detection_methods WHERE cve_id = ?
                 ORDER BY name""",
            (cve_id,),
        ).fetchall()
        references = self.database.connection.execute(
            """SELECT url, kind, label FROM vulnerability_references
               WHERE cve_id = ? ORDER BY kind, url""",
            (cve_id,),
        ).fetchall()

        return {
            "cve_id": row[0],
            "name": row[1],
            "description": row[2],
            "published_date": row[3],
            "updated_date": row[4],
            "severity": row[5],
            "cvss": row[6],
            "cvss_vector": row[7],
            "cwe": row[8],
            "vendor": row[9],
            "product": row[10],
            "component": row[11],
            "impact": row[12],
            "remote_detection": row[13],
            "exploitation_status": row[14],
            "known_exploited": bool(row[15]),
            "source": {
                "kind": row[16],
                "description": row[17],
                "retrieved_at": row[18],
            },
            "inserted_at": row[19],
            "last_validated_at": row[20],
            "affected_versions": [
                {
                    "vendor": a[0], "product": a[1], "component": a[2],
                    "version_spec": a[3], "context": a[4],
                }
                for a in affected
            ],
            "fixed_versions": [
                {
                    "vendor": f[0], "product": f[1], "component": f[2],
                    "version_spec": f[3], "backport_note": f[4],
                }
                for f in fixed
            ],
            "conditions": [
                {
                    "description": c[0],
                    "requires_authenticated_access": bool(c[1]),
                    "requires_specific_config": bool(c[2]),
                    "config_example": c[3],
                }
                for c in conditions
            ],
            "detection_methods": [
                {
                    "name": m[0], "description": m[1],
                    "remote_detection": m[2],
                    "requires_authenticated_inventory": bool(m[3]),
                    "requires_lab_validation": bool(m[4]),
                }
                for m in methods
            ],
            "categories": _many(
                "SELECT category FROM vulnerability_categories WHERE cve_id = ?"
            ),
            "protocols": _many(
                "SELECT protocol FROM vulnerability_protocols WHERE cve_id = ?"
            ),
            "limitations": _many(
                "SELECT limitation FROM vulnerability_limitations WHERE cve_id = ?"
            ),
            "references": [
                {"url": r[0], "kind": r[1], "label": r[2]} for r in references
            ],
        }

    def search_vulnerabilities(
        self,
        keyword: str | None = None,
        product: str | None = None,
        vendor: str | None = None,
        category: str | None = None,
        protocol: str | None = None,
        severity: str | None = None,
        cwe: str | None = None,
        year: str | None = None,
        exploitation_status: str | None = None,
        verification_status: str | None = None,
        limit: int = 20,
        offset: int = 0,
    ) -> list[dict]:
        """Search with combinable filters, all values bound as parameters."""
        if not 1 <= limit <= 100:
            raise ValueError("limit must be between 1 and 100")
        if offset < 0:
            raise ValueError("offset must be non-negative")
        if severity is not None and severity not in SEVERITIES:
            raise ValueError(f"severity must be one of {SEVERITIES}")
        if verification_status is not None and (
            verification_status not in VERIFICATION_STATUSES
        ):
            raise ValueError(
                f"verification_status must be one of {VERIFICATION_STATUSES}"
            )
        if exploitation_status is not None and (
            exploitation_status not in EXPLOITATION_STATUSES
        ):
            raise ValueError(
                f"exploitation_status must be one of {EXPLOITATION_STATUSES}"
            )

        where: list[str] = []
        params: list[object] = []

        if keyword:
            where.append(
                "(v.name LIKE ? OR v.description LIKE ? OR v.cve_id LIKE ?)"
            )
            needle = f"%{keyword}%"
            params.extend([needle, needle, needle])
        if product:
            where.append("v.product = ?")
            params.append(product)
        if vendor:
            where.append("v.vendor = ?")
            params.append(vendor)
        if severity:
            where.append("v.severity = ?")
            params.append(severity)
        if cwe:
            where.append("v.cwe = ?")
            params.append(cwe)
        if year:
            where.append("substr(COALESCE(v.published_date, ''), 1, 4) = ?")
            params.append(year)
        if exploitation_status:
            where.append("v.exploitation_status = ?")
            params.append(exploitation_status)
        if verification_status:
            where.append("v.source_kind = ?")
            params.append(verification_status)
        if category:
            where.append(
                """EXISTS (SELECT 1 FROM vulnerability_categories c
                            WHERE c.cve_id = v.cve_id AND c.category = ?)"""
            )
            params.append(category)
        if protocol:
            where.append(
                """EXISTS (SELECT 1 FROM vulnerability_protocols p
                            WHERE p.cve_id = v.cve_id AND p.protocol = ?)"""
            )
            params.append(protocol)

        clause = (" WHERE " + " AND ".join(where)) if where else ""
        params.extend([limit, offset])
        rows = self.database.connection.execute(
            f"""SELECT v.cve_id, v.name, v.severity, v.product, v.vendor,
                       (SELECT GROUP_CONCAT(c.category, ',')
                          FROM vulnerability_categories c
                         WHERE c.cve_id = v.cve_id) AS categories,
                       substr(COALESCE(v.published_date, ''), 1, 4) AS year,
                       v.source_kind
                  FROM vulnerabilities v{clause}
                 ORDER BY v.cve_id
                 LIMIT ? OFFSET ?""",
            tuple(params),
        ).fetchall()
        return [
            {
                "cve_id": row[0],
                "name": row[1],
                "severity": row[2],
                "product": row[3],
                "vendor": row[4],
                "categories": (row[5] or "").split(",") if row[5] else [],
                "year": row[6] or None,
                "verification_status": row[7],
            }
            for row in rows
        ]

    def stats(self) -> dict:
        """Aggregate counts; never invents numbers for an empty base."""
        connection = self.database.connection
        total = int(
            connection.execute("SELECT COUNT(*) FROM vulnerabilities").fetchone()[0]
        )

        def _counts(sql: str) -> dict[str, int]:
            return {
                str(row[0]): int(row[1])
                for row in connection.execute(sql).fetchall()
            }

        by_severity = _counts(
            "SELECT severity, COUNT(*) FROM vulnerabilities "
            "GROUP BY severity ORDER BY severity"
        )
        by_category = _counts(
            "SELECT category, COUNT(*) FROM vulnerability_categories "
            "GROUP BY category ORDER BY COUNT(*) DESC, category"
        )
        by_protocol = _counts(
            "SELECT protocol, COUNT(*) FROM vulnerability_protocols "
            "GROUP BY protocol ORDER BY COUNT(*) DESC, protocol"
        )
        by_vendor = _counts(
            "SELECT vendor, COUNT(*) FROM vulnerabilities "
            "GROUP BY vendor ORDER BY COUNT(*) DESC, vendor"
        )
        by_year = _counts(
            "SELECT substr(COALESCE(published_date, ''), 1, 4) AS year, "
            "COUNT(*) FROM vulnerabilities "
            "WHERE published_date IS NOT NULL "
            "GROUP BY year ORDER BY year"
        )
        known_exploited = int(
            connection.execute(
                "SELECT COUNT(*) FROM vulnerabilities WHERE known_exploited = 1"
            ).fetchone()[0]
        )
        outdated = int(
            connection.execute(
                """SELECT COUNT(*) FROM vulnerabilities
                   WHERE last_validated_at IS NULL
                      OR last_validated_at < inserted_at"""
            ).fetchone()[0]
        )
        insufficient = int(
            connection.execute(
                """SELECT COUNT(*) FROM vulnerabilities v
                   WHERE (v.cvss IS NULL OR v.cvss_vector IS NULL)
                      AND v.source_kind IN ('inferred', 'unverified')"""
            ).fetchone()[0]
        )
        return {
            "total": total,
            "by_severity": by_severity,
            "by_category": by_category,
            "by_protocol": by_protocol,
            "by_vendor": by_vendor,
            "by_year": by_year,
            "known_exploited": known_exploited,
            "outdated_records": outdated,
            "insufficient_data": insufficient,
        }
