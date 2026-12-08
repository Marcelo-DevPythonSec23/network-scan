"""Download and validate the IANA service/port CSV registry."""

import csv
import io
import urllib.error
import urllib.parse
import urllib.request
from typing import Literal, cast

from knowledge.models import PortEntry


IANA_CSV_URL = (
    "https://www.iana.org/assignments/service-names-port-numbers/"
    "service-names-port-numbers.csv"
)
REQUEST_TIMEOUT_SECONDS = 10
MAX_RESPONSE_BYTES = 16 * 1024 * 1024
MAX_PORT_RANGE_WIDTH = 1024
MAX_NORMALIZED_ENTRIES = 100_000


class KnowledgeSourceError(Exception):
    """Raised when the upstream registry cannot be downloaded or validated."""


def _validate_iana_origin(url: str, *, redirect: bool = False) -> None:
    """Allow only the HTTPS IANA host, before redirects and after download."""
    try:
        parsed = urllib.parse.urlsplit(url)
        hostname = parsed.hostname
    except ValueError as exc:
        raise KnowledgeSourceError(f"IANA URL has an invalid origin: {url!r}") from exc
    if parsed.scheme.lower() != "https" or hostname != "www.iana.org":
        subject = "redirect" if redirect else "response"
        raise KnowledgeSourceError(
            f"IANA {subject} has a disallowed origin: {url!r}"
        )


class _IanaRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Reject cross-origin redirects before urllib issues another request."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urllib.parse.urljoin(req.full_url, newurl)
        _validate_iana_origin(target, redirect=True)
        return super().redirect_request(req, fp, code, msg, headers, target)


def fetch_iana_ports() -> tuple[PortEntry, ...]:
    """Download a bounded CSV response, then parse it before touching the DB."""
    request = urllib.request.Request(
        IANA_CSV_URL,
        headers={
            "Accept": "text/csv",
            "User-Agent": "network-scanner/0.1 (local port knowledge updater)",
        },
    )
    try:
        opener = urllib.request.build_opener(_IanaRedirectHandler())
        with opener.open(request, timeout=REQUEST_TIMEOUT_SECONDS) as response:
            _validate_iana_origin(response.geturl())
            content_length = response.headers.get("Content-Length")
            body = response.read(MAX_RESPONSE_BYTES + 1)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise KnowledgeSourceError(f"could not download IANA registry: {exc}") from exc

    if len(body) > MAX_RESPONSE_BYTES:
        raise KnowledgeSourceError("IANA registry response exceeds the size limit")
    if content_length is not None:
        try:
            expected_length = int(content_length)
        except ValueError as exc:
            raise KnowledgeSourceError("IANA response has an invalid Content-Length") from exc
        if expected_length != len(body):
            raise KnowledgeSourceError("IANA registry response was incomplete")
    return parse_iana_csv(body)


def parse_iana_csv(body: bytes) -> tuple[PortEntry, ...]:
    """Parse assigned TCP/UDP service entries; ignore other protocols/blank rows."""
    try:
        text = body.decode("utf-8-sig")
        reader = csv.DictReader(io.StringIO(text))
        required_columns = {
            "Service Name", "Port Number", "Transport Protocol", "Description"
        }
        if not reader.fieldnames or not required_columns.issubset(reader.fieldnames):
            raise KnowledgeSourceError("IANA CSV is missing expected columns")

        entries: dict[tuple[int, str, str], PortEntry] = {}
        for line_number, row in enumerate(reader, start=2):
            if None in row:
                raise KnowledgeSourceError(f"malformed CSV row at line {line_number}")

            service = (row.get("Service Name") or "").strip()
            protocol = (row.get("Transport Protocol") or "").strip().lower()
            if not service or protocol not in {"tcp", "udp"}:
                continue

            raw_port = (row.get("Port Number") or "").strip()
            # IANA can register a service name before assigning it a port.
            if not raw_port:
                continue
            port_range = _parse_port_range(raw_port, line_number)
            description = (row.get("Description") or "").strip()
            for port in port_range:
                entry = PortEntry(
                    port, cast("Literal['tcp', 'udp']", protocol), service, description
                )
                key = (entry.port, entry.protocol, entry.service)
                previous = entries.get(key)
                if previous is not None and previous != entry:
                    raise KnowledgeSourceError(
                        f"conflicting duplicate entry at CSV line {line_number}"
                    )
                entries[key] = entry
                if len(entries) > MAX_NORMALIZED_ENTRIES:
                    raise KnowledgeSourceError("IANA registry contains too many entries")
    except (UnicodeError, csv.Error) as exc:
        raise KnowledgeSourceError(f"invalid IANA CSV: {exc}") from exc

    if not entries:
        raise KnowledgeSourceError("IANA CSV contains no usable TCP/UDP port entries")
    return tuple(entries.values())


def _parse_port_range(value: str, line_number: int) -> range:
    """Validate an IANA port number or a bounded inclusive port range."""
    parts = value.split("-")
    if len(parts) not in {1, 2} or any(
        not part.isdecimal() or len(part) > 5 for part in parts
    ):
        raise KnowledgeSourceError(
            f"invalid port number at CSV line {line_number}: {value!r}"
        )

    start = int(parts[0])
    end = int(parts[-1])
    if not 1 <= start <= end <= 65535:
        raise KnowledgeSourceError(
            f"port out of range at CSV line {line_number}: {value!r}"
        )
    if end - start + 1 > MAX_PORT_RANGE_WIDTH:
        raise KnowledgeSourceError(
            f"port range is too wide at CSV line {line_number}: {value!r}"
        )
    return range(start, end + 1)
