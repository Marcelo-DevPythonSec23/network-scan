"""Passive TCP-based operating-system fingerprinting.

This module probes a host using only ordinary TCP sockets -- no raw packets,
no privileged operations, no application requests. It returns an
:class:`OSFingerprint` whose status is honest about what ordinary ``connect()``
probes can and cannot prove: a spontaneous banner supports a ``possible`` or
``probable`` guess at best, and a host that only yields a port state stays
``unknown``.
"""

from __future__ import annotations

import errno
import socket
from typing import Literal

from discovery.result import ScanResult
from fingerprint.OS import OSFingerprint, OSEvidence

# Maximum bytes read from a spontaneous banner.  A banner is never requested;
# we only read what the server volunteers right after the TCP handshake.
MAX_BANNER_BYTES = 4096

# Banners that carry a weak but concrete OS hint.  Confidence is deliberately
# low: many services run on any operating system, and banners can be forged.
_BANNER_HINTS: tuple[tuple[str, str, str | None, float], ...] = (
    # (needle, family, name, confidence).  Only OS-specific tokens move the
    # needle: HTTP/SMTP/FTP/IMAP/POP3 run on any operating system and are
    # deliberately absent.
    ("microsoft", "Windows", "Windows", 0.6),
    ("windows", "Windows", "Windows", 0.55),
    ("openssh", "Linux/Unix", "OpenSSH", 0.5),
    ("ssh-", "Linux/Unix", None, 0.25),
)


def _classify_from_banner(banner: str) -> tuple[str | None, str | None, float]:
    """Infer a weak OS guess from a spontaneous banner.

    Returns ``(family, name, confidence)``.  Common service banners (HTTP,
    SMTP, FTP, IMAP, POP3) run on any operating system, so they do not move
    the needle; only OS-specific tokens do.
    """
    lowered = banner.lower()
    for needle, family, name, confidence in _BANNER_HINTS:
        if needle in lowered:
            return (family, name, confidence)
    return (None, None, 0.0)


def assess_os(target: str, port: int, timeout: float = 2.0) -> OSFingerprint:
    """Assess the operating system of ``target`` using passive TCP probes.

    A single TCP connection is attempted.  If it succeeds, the socket is read
    once for a spontaneous banner (nothing is sent).  The banner, when
    present, supports a weak OS guess; port state alone never does.
    """
    if not isinstance(target, str) or not target.strip():
        raise ValueError("target cannot be empty")
    if (
        isinstance(port, bool)
        or not isinstance(port, int)
        or not 1 <= port <= 65535
    ):
        raise ValueError(f"port must be between 1 and 65535: {port!r}")
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not 0.0 < timeout <= 30.0
    ):
        raise ValueError(f"timeout must be between 0 and 30 seconds: {timeout!r}")

    evidence: list[OSEvidence] = [
        OSEvidence("tcp_connect", f"TCP/{port} connect attempted")
    ]

    try:
        with socket.create_connection((target, port), timeout=timeout) as sock:
            # Connected: the port is open.  Read only what the server
            # volunteers; never send an application request.
            sock.settimeout(timeout)
            banner_text = ""
            try:
                banner = sock.recv(MAX_BANNER_BYTES)
                if banner:
                    banner_text = banner.decode("latin-1", "replace").strip()
                    evidence.append(
                        OSEvidence("spontaneous_banner", banner_text[:200])
                    )
            except (socket.timeout, TimeoutError):
                evidence.append(OSEvidence("banner_read", "no banner within timeout"))
            except OSError as exc:
                evidence.append(
                    OSEvidence(
                        "banner_read",
                        f"{type(exc).__name__}: {exc or type(exc).__name__}",
                    )
                )

            family, name, confidence = _classify_from_banner(banner_text)

            # Only a concrete OS candidate (family or name) supports a
            # non-unknown assessment; a service banner alone does not.
            if family or name:
                status: Literal["identified", "probable", "possible", "unknown"] = (
                    "probable" if confidence >= 0.5 else "possible"
                )
                return OSFingerprint(
                    target=target,
                    status=status,
                    family=family,
                    name=name,
                    confidence=confidence,
                    evidence=tuple(evidence),
                )

            # Port open but no OS-revealing banner.
            return OSFingerprint(
                target=target,
                status="unknown",
                evidence=tuple(evidence),
            )

    except ConnectionRefusedError:
        evidence.append(OSEvidence("tcp_connect", f"TCP/{port} closed (RST)"))
        return OSFingerprint(target=target, status="unknown", evidence=tuple(evidence))
    except socket.timeout:
        evidence.append(OSEvidence("tcp_connect", f"TCP/{port} timeout"))
        return OSFingerprint(target=target, status="unknown", evidence=tuple(evidence))
    except ConnectionResetError as exc:
        evidence.append(
            OSEvidence(
                "tcp_connect",
                f"TCP/{port} {type(exc).__name__}: {exc or type(exc).__name__}",
            )
        )
        return OSFingerprint(target=target, status="unknown", evidence=tuple(evidence))
    except OSError as exc:
        if exc.errno in {errno.EMFILE, errno.ENFILE}:
            raise
        evidence.append(
            OSEvidence(
                "tcp_connect",
                f"TCP/{port} {type(exc).__name__}: {exc or type(exc).__name__}",
            )
        )
        return OSFingerprint(target=target, status="unknown", evidence=tuple(evidence))
