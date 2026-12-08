"""Evidence-based TCP service identification from observed banners.

This module only reports what a probe observed. A recognized banner supports a
candidate service at a stated confidence level; a missing or unrecognized
banner is reported as ``unidentified`` and never as "no service". A port
assignment from the local IANA records is also not proof that a service is
active (AGENTS.md §8.2 and §9), so this module does not use port numbers to
claim a service.

Only passive TCP banners are collected here. Several protocols (HTTP, SMTP
commands, Redis ``PING``) require an application request before they answer;
those active probes belong to later increments and are listed as a limitation
of every result.
"""

import errno
import re
import socket
from dataclasses import dataclass
from typing import Literal

ServiceConfidence = Literal["high", "medium"]
ServiceState = Literal["identified", "unidentified", "unreachable"]

DEFAULT_SERVICE_PORTS = (22, 80, 443)
MAX_SERVICE_TIMEOUT = 30.0
MAX_BANNER_BYTES = 4096
MAX_BANNER_PREVIEW = 120

# File-descriptor exhaustion describes the scanner, not the target. It is
# re-raised so the orchestrator can report it as a local condition instead of
# mislabeling every port as unreachable (AGENTS.md §4.2).
_FILE_DESCRIPTOR_ERRNOS = frozenset({errno.EMFILE, errno.ENFILE})

_LIMITATIONS = (
    "passive banner only: no application request was sent",
    "a missing or unrecognized banner does not prove the port is unused",
)


class BannerTimeout(TimeoutError):
    """The TCP connection succeeded but no banner arrived before the timeout.

    Separating this from a connect timeout keeps a silent but reachable service
    from being reported as ``unreachable`` (VAL4-003).
    """

# Banner signatures ordered from most to least specific. ``high`` confidence
# means the marker is protocol-specific; ``medium`` means a greeting that
# strongly suggests a family but could be emulated by another server.
_RULES: tuple[
    tuple[re.Pattern[str], str, ServiceConfidence, str], ...
] = (
    (re.compile(r"^SSH-\d+(?:\.\d+)?-"), "ssh", "high", "SSH identification string"),
    (
        re.compile(r"^220[\s-].*(?:SMTP|ESMTP)", re.IGNORECASE),
        "smtp", "medium", "SMTP greeting",
    ),
    (
        re.compile(
            r"^220[\s-].*(?:FTP|FileZilla|vsFTPd|ProFTPD|Pure-FTPd|Microsoft FTP)",
            re.IGNORECASE,
        ),
        "ftp", "medium", "FTP greeting",
    ),
    (
        re.compile(r"^\* (?:OK|PREAUTH)", re.IGNORECASE),
        "imap", "medium", "IMAP greeting",
    ),
    (re.compile(r"^\+OK", re.IGNORECASE), "pop3", "medium", "POP3 greeting"),
    (re.compile(r"^RFB \d{3}\.\d{3}"), "vnc", "high", "RFB protocol version"),
    (re.compile(r"^AMQP"), "amqp", "high", "AMQP protocol header"),
    (
        re.compile(r"(?:mysql_native_password|caching_sha2_password)"),
        "mysql", "medium", "MySQL authentication greeting",
    ),
)


@dataclass(frozen=True)
class ServiceEvidence:
    """A directly observed signal that supports (or fails to support) a service."""

    method: str
    observation: str

    def __post_init__(self) -> None:
        if not isinstance(self.method, str) or not self.method.strip():
            raise ValueError("evidence method cannot be empty")
        if not isinstance(self.observation, str) or not self.observation.strip():
            raise ValueError("evidence observation cannot be empty")


@dataclass(frozen=True)
class ServiceIdentification:
    """Observed service candidate with its evidence and stated confidence.

    A non-``identified`` result cannot carry a service or confidence, which
    keeps "unidentified" from being read as a weak identification.
    """

    host: str
    port: int
    protocol: Literal["tcp"] = "tcp"
    state: ServiceState = "unidentified"
    service: str | None = None
    confidence: ServiceConfidence | None = None
    evidence: tuple[ServiceEvidence, ...] = ()
    limitations: tuple[str, ...] = _LIMITATIONS

    def __post_init__(self) -> None:
        if not isinstance(self.host, str) or not self.host.strip():
            raise ValueError("host cannot be empty")
        if (
            isinstance(self.port, bool)
            or not isinstance(self.port, int)
            or not 1 <= self.port <= 65535
        ):
            raise ValueError(f"port must be between 1 and 65535: {self.port!r}")
        if self.protocol != "tcp":
            raise ValueError(f"unsupported protocol: {self.protocol}")
        if self.state not in {"identified", "unidentified", "unreachable"}:
            raise ValueError(f"unsupported service state: {self.state}")
        if self.confidence not in {None, "high", "medium"}:
            raise ValueError(f"unsupported service confidence: {self.confidence}")

        evidence = tuple(self.evidence)
        if not all(isinstance(item, ServiceEvidence) for item in evidence):
            raise TypeError("evidence must contain ServiceEvidence values")
        object.__setattr__(self, "evidence", evidence)

        limitations = tuple(self.limitations)
        if not all(isinstance(item, str) and item.strip() for item in limitations):
            raise ValueError("limitations must contain non-empty strings")
        object.__setattr__(self, "limitations", limitations)

        if self.state == "identified":
            if not isinstance(self.service, str) or not self.service.strip():
                raise ValueError("an identified service needs a name")
            if self.confidence is None:
                raise ValueError("an identified service needs a confidence")
            if not evidence:
                raise ValueError("an identified service needs supporting evidence")
        else:
            if self.service is not None or self.confidence is not None:
                raise ValueError(
                    "a non-identified result cannot claim a service or confidence"
                )
            if not evidence:
                raise ValueError("every probed result needs at least one observation")


def _preview(banner: bytes) -> str:
    """Return the first line of a banner, bounded and decoded without failure."""
    first_line = banner.split(b"\n", 1)[0].rstrip(b"\r")
    text = first_line.decode("latin-1", "replace")
    if len(text) > MAX_BANNER_PREVIEW:
        return text[:MAX_BANNER_PREVIEW] + "..."
    return text


def _classify(banner: bytes) -> tuple[str | None, ServiceConfidence | None, str | None]:
    """Map a banner to a service candidate, or to no candidate at all."""
    if banner.startswith(b"\x16\x03"):
        return "tls", "high", "TLS handshake record (0x16 0x03)"

    text = banner.decode("latin-1", "replace")
    for pattern, service, confidence, description in _RULES:
        if pattern.search(text):
            return service, confidence, description
    return None, None, None


def grab_banner(
    host: str,
    port: int,
    timeout: float = 2.0,
    max_bytes: int = MAX_BANNER_BYTES,
) -> bytes:
    """Connect once and collect the server's initial bytes without sending.

    Reading stops at the first line break, when the peer closes, when
    ``max_bytes`` is reached, or when the read timeout expires. A server that
    stays silent yields ``b""``.
    """
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        chunks: list[bytes] = []
        total = 0
        timed_out = False
        while total < max_bytes:
            try:
                chunk = sock.recv(min(1024, max_bytes - total))
            except (socket.timeout, TimeoutError):
                timed_out = True
                break
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if b"\n" in b"".join(chunks):
                break
        data = b"".join(chunks)
        if not data and timed_out:
            raise BannerTimeout(f"no banner within {timeout:g}s (read timeout)")
        return data


def identify_service(
    host: str, port: int, timeout: float = 2.0
) -> ServiceIdentification:
    """Probe one TCP port and report the observed banner and its interpretation."""
    try:
        banner = grab_banner(host, port, timeout)
    except BannerTimeout as exc:
        return ServiceIdentification(
            host,
            port,
            "tcp",
            "unidentified",
            evidence=(ServiceEvidence("banner", str(exc)),),
        )
    except ConnectionRefusedError:
        return ServiceIdentification(
            host,
            port,
            "tcp",
            "unreachable",
            evidence=(ServiceEvidence("tcp_connect", "connection refused (RST)"),),
        )
    except (socket.timeout, TimeoutError):
        return ServiceIdentification(
            host,
            port,
            "tcp",
            "unreachable",
            evidence=(
                ServiceEvidence("tcp_connect", f"no connection within {timeout:g}s"),
            ),
        )
    except OSError as exc:
        if exc.errno in _FILE_DESCRIPTOR_ERRNOS:
            raise
        detail = f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__
        return ServiceIdentification(
            host,
            port,
            "tcp",
            "unreachable",
            evidence=(ServiceEvidence("tcp_connect", detail),),
        )

    if not banner:
        return ServiceIdentification(
            host,
            port,
            "tcp",
            "unidentified",
            evidence=(
                ServiceEvidence("banner", "peer closed before sending a banner"),
            ),
        )

    service, confidence, description = _classify(banner)
    preview = _preview(banner)
    if service is None:
        return ServiceIdentification(
            host,
            port,
            "tcp",
            "unidentified",
            evidence=(ServiceEvidence("banner", f"unrecognized banner: {preview}"),),
        )

    return ServiceIdentification(
        host,
        port,
        "tcp",
        "identified",
        service,
        confidence,
        evidence=(
            ServiceEvidence("banner", f"{description}; observed: {preview}"),
        ),
    )
