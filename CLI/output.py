"""Serialization of observations for text, JSON and CSV output.

The domain models stay independent from presentation. Each ``*_row`` function
turns one result into a plain dictionary, and ``render_rows`` serializes a list
of those dictionaries. JSON keeps native types (numbers, null, lists); CSV
flattens nested values into a single cell.

CSV cells that begin with a spreadsheet formula character are prefixed with an
apostrophe so a hostile banner or header cannot execute as a formula when the
file is opened in a spreadsheet program. The prefix is a presentation-only
escape; JSON keeps the original value.
"""

import csv
import io
import json
from typing import Literal, Sequence


OutputFormat = Literal["text", "json", "csv"]
OUTPUT_FORMATS = ("text", "json", "csv")

SCAN_FIELDS = ("host", "port", "protocol", "state", "reason", "detail", "target")
HOST_FIELDS = ("host", "state", "port", "evidence")
SERVICE_FIELDS = (
    "host", "port", "protocol", "state", "service", "confidence",
    "evidence", "limitations",
)
HTTP_FIELDS = (
    "host", "port", "scheme", "state", "status_code", "reason", "headers",
    "tls", "evidence", "limitations",
)

# Leading characters that spreadsheet programs may treat as a formula.
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _evidence_rows(evidence: Sequence[object]) -> list[dict[str, str]]:
    return [
        {"method": item.method, "observation": item.observation}  # type: ignore[attr-defined]
        for item in evidence
    ]


def scan_row(result: object) -> dict[str, object]:
    return {
        "host": result.host,  # type: ignore[attr-defined]
        "port": result.port,  # type: ignore[attr-defined]
        "protocol": result.protocol,  # type: ignore[attr-defined]
        "state": result.state,  # type: ignore[attr-defined]
        "reason": result.reason,  # type: ignore[attr-defined]
        "detail": result.detail,  # type: ignore[attr-defined]
        "target": result.target,  # type: ignore[attr-defined]
    }


def host_row(result: object) -> dict[str, object]:
    return {
        "host": result.host,  # type: ignore[attr-defined]
        "state": result.state,  # type: ignore[attr-defined]
        "port": result.port,  # type: ignore[attr-defined]
        "evidence": result.evidence,  # type: ignore[attr-defined]
    }


def service_row(result: object) -> dict[str, object]:
    return {
        "host": result.host,  # type: ignore[attr-defined]
        "port": result.port,  # type: ignore[attr-defined]
        "protocol": result.protocol,  # type: ignore[attr-defined]
        "state": result.state,  # type: ignore[attr-defined]
        "service": result.service,  # type: ignore[attr-defined]
        "confidence": result.confidence,  # type: ignore[attr-defined]
        "evidence": _evidence_rows(result.evidence),  # type: ignore[attr-defined]
        "limitations": list(result.limitations),  # type: ignore[attr-defined]
    }


def http_row(result: object) -> dict[str, object]:
    tls = result.tls  # type: ignore[attr-defined]
    return {
        "host": result.host,  # type: ignore[attr-defined]
        "port": result.port,  # type: ignore[attr-defined]
        "scheme": result.scheme,  # type: ignore[attr-defined]
        "state": result.state,  # type: ignore[attr-defined]
        "status_code": result.status_code,  # type: ignore[attr-defined]
        "reason": result.reason,  # type: ignore[attr-defined]
        "headers": [
            {"name": name, "value": value}
            for name, value in result.headers  # type: ignore[attr-defined]
        ],
        "tls": (
            None
            if tls is None
            else {
                "version": tls.version,
                "cipher": tls.cipher,
                "certificate_sha256": tls.certificate_sha256,
            }
        ),
        "evidence": _evidence_rows(result.evidence),  # type: ignore[attr-defined]
        "limitations": list(result.limitations),  # type: ignore[attr-defined]
    }


def _flatten(value: object) -> str:
    """Render one CSV cell, joining nested evidence/header/TLS values."""
    if value is None:
        return ""
    if isinstance(value, list):
        parts: list[str] = []
        for item in value:
            if isinstance(item, dict) and "method" in item:
                parts.append(f"{item['method']}: {item['observation']}")
            elif isinstance(item, dict) and "name" in item:
                parts.append(f"{item['name']}: {item['value']}")
            else:
                parts.append(str(item))
        return "; ".join(parts)
    if isinstance(value, dict):
        return "; ".join(
            f"{key}={item}" for key, item in value.items() if item is not None
        )
    return str(value)


def _safe_cell(value: object) -> str:
    text = _flatten(value)
    if text.startswith(_FORMULA_PREFIXES):
        return "'" + text
    return text


def render_rows(
    rows: Sequence[dict[str, object]],
    fieldnames: Sequence[str],
    output_format: OutputFormat,
) -> str:
    """Serialize rows as a JSON array or a CSV document."""
    if output_format == "json":
        return json.dumps(list(rows), ensure_ascii=False, indent=2)
    if output_format == "csv":
        buffer = io.StringIO()
        writer = csv.DictWriter(buffer, fieldnames=list(fieldnames))
        writer.writeheader()
        for row in rows:
            writer.writerow({name: _safe_cell(row.get(name)) for name in fieldnames})
        return buffer.getvalue().rstrip("\r\n")
    raise ValueError(f"unsupported structured output format: {output_format}")
