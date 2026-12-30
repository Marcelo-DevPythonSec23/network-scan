"""HTTP/HTTPS response-head observations from a single small request.

The probe sends one ``HEAD`` request, reads only the response head (bounded by
``MAX_HTTP_RESPONSE_BYTES``), and does not follow redirects or read a body.
The scheme is chosen by the caller; the port number is never used as proof of
HTTP or HTTPS.

HTTPS handshakes do not validate the certificate chain. The result records the
observed TLS version, cipher and certificate fingerprint as evidence, but it
never claims that the certificate is trusted (AGENTS.md §6.5 and §8.2).
"""

import errno
import hashlib
import ipaddress
import re
import socket
import ssl
from dataclasses import dataclass
from typing import Literal

HttpScheme = Literal["http", "https"]
HttpState = Literal["observed", "unreachable", "error"]

DEFAULT_HTTP_PORTS = (80, 443)
DEFAULT_HTTP_PATH = "/"
MAX_HTTP_TIMEOUT = 30.0
MAX_HTTP_RESPONSE_BYTES = 65536
MAX_HTTP_HEADER_LINE = 8192
MAX_HTTP_HEADERS = 64
MAX_HTTP_PATH = 2048

# File-descriptor exhaustion describes the scanner, not the target. It is
# re-raised so the orchestrator can report it as a local condition (AGENTS.md §4.2).
_FILE_DESCRIPTOR_ERRNOS = frozenset({errno.EMFILE, errno.ENFILE})

_BASE_LIMITATIONS = (
    "redirects are not followed",
    "response body is not read (HEAD request)",
)
_TLS_LIMITATION = "HTTPS certificate chain is not validated"

_STATUS_LINE = re.compile(r"^HTTP/\d(?:\.\d)?\s+(\d{3})(?:\s+(.*))?$")


@dataclass(frozen=True)
class HttpEvidence:
    """A directly observed signal collected while probing HTTP(S)."""

    method: str
    observation: str

    def __post_init__(self) -> None:
        if not isinstance(self.method, str) or not self.method.strip():
            raise ValueError("evidence method cannot be empty")
        if not isinstance(self.observation, str) or not self.observation.strip():
            raise ValueError("evidence observation cannot be empty")


@dataclass(frozen=True)
class TlsObservation:
    """Observed TLS parameters, without any claim about certificate trust."""

    version: str
    cipher: str
    certificate_sha256: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.version, str) or not self.version.strip():
            raise ValueError("TLS version cannot be empty")
        if not isinstance(self.cipher, str) or not self.cipher.strip():
            raise ValueError("TLS cipher cannot be empty")
        if self.certificate_sha256 is not None and not re.fullmatch(
            r"[0-9a-f]{64}", self.certificate_sha256
        ):
            raise ValueError("certificate_sha256 must be a lowercase SHA-256 hex digest")


@dataclass(frozen=True)
class HttpObservation:
    """Observed HTTP response head with the evidence that supports it.

    Only ``observed`` results carry a status code. ``unreachable`` and ``error``
    keep their evidence but do not claim that an HTTP service answered.
    """

    host: str
    port: int
    scheme: HttpScheme = "http"
    state: HttpState = "error"
    status_code: int | None = None
    reason: str | None = None
    headers: tuple[tuple[str, str], ...] = ()
    tls: TlsObservation | None = None
    evidence: tuple[HttpEvidence, ...] = ()
    limitations: tuple[str, ...] = _BASE_LIMITATIONS

    def __post_init__(self) -> None:
        if not isinstance(self.host, str) or not self.host.strip():
            raise ValueError("host cannot be empty")
        if (
            isinstance(self.port, bool)
            or not isinstance(self.port, int)
            or not 1 <= self.port <= 65535
        ):
            raise ValueError(f"port must be between 1 and 65535: {self.port!r}")
        if self.scheme not in {"http", "https"}:
            raise ValueError(f"unsupported scheme: {self.scheme}")
        if self.state not in {"observed", "unreachable", "error"}:
            raise ValueError(f"unsupported HTTP state: {self.state}")
        if self.status_code is not None and (
            isinstance(self.status_code, bool)
            or not isinstance(self.status_code, int)
            or not 100 <= self.status_code <= 599
        ):
            raise ValueError(f"invalid HTTP status code: {self.status_code!r}")
        if self.reason is not None and not isinstance(self.reason, str):
            raise ValueError("reason must be a string or None")
        if self.scheme == "http" and self.tls is not None:
            raise ValueError("plain HTTP observations cannot carry TLS data")

        headers = tuple(self.headers)
        if not all(
            isinstance(item, tuple)
            and len(item) == 2
            and all(isinstance(part, str) for part in item)
            for item in headers
        ):
            raise TypeError("headers must contain (name, value) string pairs")
        object.__setattr__(self, "headers", headers)

        evidence = tuple(self.evidence)
        if not all(isinstance(item, HttpEvidence) for item in evidence):
            raise TypeError("evidence must contain HttpEvidence values")
        object.__setattr__(self, "evidence", evidence)

        limitations = tuple(self.limitations)
        if not all(isinstance(item, str) and item.strip() for item in limitations):
            raise ValueError("limitations must contain non-empty strings")
        object.__setattr__(self, "limitations", limitations)

        if not evidence:
            raise ValueError("every probed result needs at least one observation")
        if self.state == "observed" and self.status_code is None:
            raise ValueError("an observed response needs a status code")
        if self.state == "unreachable" and self.status_code is not None:
            raise ValueError("an unreachable result cannot carry a status code")


def validate_path(path: str) -> str:
    """Reject paths that could break the request line or exceed the bound.

    Only printable ASCII without spaces is accepted, so the request line stays
    well formed; a caller that needs a space must percent-encode it (``%20``).
    """
    if not isinstance(path, str) or not path.startswith("/"):
        raise ValueError("path must start with '/'")
    if len(path) > MAX_HTTP_PATH:
        raise ValueError(f"path must be at most {MAX_HTTP_PATH} characters")
    if any(not 0x21 <= ord(character) <= 0x7E for character in path):
        raise ValueError(
            "path must contain only printable ASCII without spaces "
            "(percent-encode spaces)"
        )
    return path


def _validate_host_header(value: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("host header cannot be empty")
    if len(value) > 253:
        raise ValueError("host header is too long")
    if any(
        character.isspace() or ord(character) < 0x21 or ord(character) == 0x7F
        for character in value
    ):
        raise ValueError(
            "host header must not contain whitespace or control characters"
        )
    return value


def _build_request(host_header: str, path: str) -> bytes:
    _validate_host_header(host_header)
    validate_path(path)
    return (
        f"HEAD {path} HTTP/1.0\r\n"
        f"Host: {host_header}\r\n"
        "User-Agent: network-scanner/0.1\r\n"
        "Accept: */*\r\n"
        "Connection: close\r\n"
        "\r\n"
    ).encode("ascii", "strict")


def parse_response_head(
    data: bytes,
) -> tuple[int | None, str | None, tuple[tuple[str, str], ...]]:
    """Parse the status line and headers of a bounded HTTP response head."""
    text = data.decode("latin-1", "replace")
    lines = text.split("\r\n") if "\r\n" in text else text.split("\n")
    if not lines:
        return None, None, ()

    match = _STATUS_LINE.match(lines[0].strip())
    if match is None:
        return None, None, ()

    status_code = int(match.group(1))
    reason = (match.group(2) or "").strip() or None
    headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        if not line.strip():
            break
        if len(line) > MAX_HTTP_HEADER_LINE:
            continue
        if ":" not in line:
            continue
        name, value = line.split(":", 1)
        name = name.strip()
        if not name:
            continue
        headers.append((name, value.strip()))
        if len(headers) >= MAX_HTTP_HEADERS:
            break
    return status_code, reason, tuple(headers)


def _connect(
    host: str,
    port: int,
    timeout: float,
    use_tls: bool,
    server_hostname: str | None,
) -> tuple[socket.socket, TlsObservation | None]:
    raw = socket.create_connection((host, port), timeout=timeout)
    if not use_tls:
        return raw, None

    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    sni = server_hostname
    if sni is not None:
        try:
            ipaddress.ip_address(sni)
        except ValueError:
            pass
        else:
            sni = None
    try:
        wrapped = context.wrap_socket(raw, server_hostname=sni)
    except Exception:
        raw.close()
        raise

    cipher = wrapped.cipher()
    certificate = wrapped.getpeercert(binary_form=True)
    tls = TlsObservation(
        version=wrapped.version() or "unknown",
        cipher=cipher[0] if cipher else "unknown",
        certificate_sha256=(
            hashlib.sha256(certificate).hexdigest() if certificate else None
        ),
    )
    return wrapped, tls


def _read_head(sock: socket.socket, max_bytes: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while total < max_bytes:
        try:
            chunk = sock.recv(min(4096, max_bytes - total))
        except (socket.timeout, TimeoutError):
            break
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
        joined = b"".join(chunks)
        if b"\r\n\r\n" in joined or b"\n\n" in joined:
            break
    data = b"".join(chunks)
    # Keep only the response head; a server is not supposed to send a body for
    # HEAD, but if it does we neither need nor retain it.
    ends = [
        index + len(delimiter)
        for delimiter in (b"\r\n\r\n", b"\n\n")
        if (index := data.find(delimiter)) != -1
    ]
    return data[: min(ends)] if ends else data


def observe_http(
    host: str,
    port: int,
    *,
    tls: bool = False,
    path: str = DEFAULT_HTTP_PATH,
    timeout: float = 5.0,
    server_hostname: str | None = None,
) -> HttpObservation:
    """Send one HEAD request and report the observed response head."""
    scheme: HttpScheme = "https" if tls else "http"
    limitations = (
        (*_BASE_LIMITATIONS, _TLS_LIMITATION)
        if tls
        else _BASE_LIMITATIONS
    )
    host_header = server_hostname or host

    try:
        request = _build_request(host_header, path)
    except ValueError as exc:
        return HttpObservation(
            host, port, scheme, "error",
            evidence=(HttpEvidence("request", f"invalid request: {exc}"),),
            limitations=limitations,
        )

    try:
        sock, tls_observation = _connect(host, port, timeout, tls, server_hostname)
    except ConnectionRefusedError:
        return HttpObservation(
            host, port, scheme, "unreachable",
            evidence=(HttpEvidence("tcp_connect", "connection refused (RST)"),),
            limitations=limitations,
        )
    except (socket.timeout, TimeoutError):
        return HttpObservation(
            host, port, scheme, "unreachable",
            evidence=(
                HttpEvidence("tcp_connect", f"no connection within {timeout:g}s"),
            ),
            limitations=limitations,
        )
    except ssl.SSLError as exc:
        return HttpObservation(
            host, port, scheme, "error",
            evidence=(HttpEvidence("tls_handshake", f"TLS handshake failed: {exc}"),),
            limitations=limitations,
        )
    except OSError as exc:
        if exc.errno in _FILE_DESCRIPTOR_ERRNOS:
            raise
        detail = f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__
        return HttpObservation(
            host, port, scheme, "unreachable",
            evidence=(HttpEvidence("tcp_connect", detail),),
            limitations=limitations,
        )

    try:
        with sock:
            sock.sendall(request)
            data = _read_head(sock, MAX_HTTP_RESPONSE_BYTES)
    except (socket.timeout, TimeoutError):
        return HttpObservation(
            host, port, scheme, "error",
            evidence=(
                HttpEvidence(
                    "http_response",
                    f"no response head within {timeout:g}s after the request",
                ),
            ),
            limitations=limitations,
            tls=tls_observation,
        )
    except OSError as exc:
        if exc.errno in _FILE_DESCRIPTOR_ERRNOS:
            raise
        detail = f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__
        return HttpObservation(
            host, port, scheme, "error",
            evidence=(HttpEvidence("http_response", detail),),
            limitations=limitations,
            tls=tls_observation,
        )

    status_code, reason, headers = parse_response_head(data)
    if status_code is None:
        preview = data.split(b"\n", 1)[0][:120].decode("latin-1", "replace")
        return HttpObservation(
            host, port, scheme, "error",
            evidence=(
                HttpEvidence(
                    "http_response",
                    f"no HTTP status line in response: {preview}",
                ),
            ),
            limitations=limitations,
            tls=tls_observation,
        )

    observed = f"HEAD {path} HTTP/1.0"
    response = f"HTTP {status_code}" + (f" {reason}" if reason else "")
    return HttpObservation(
        host,
        port,
        scheme,
        "observed",
        status_code,
        reason,
        headers,
        tls_observation,
        evidence=(
            HttpEvidence("request", observed),
            HttpEvidence("response", response),
        ),
        limitations=limitations,
    )
