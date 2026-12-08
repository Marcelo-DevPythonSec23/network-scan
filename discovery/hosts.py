"""IPv4 host discovery based on TCP reachability signals.

Host discovery answers a narrower question than a port scan: does a target
answer IP traffic at all? A refused TCP connection (RST) is as useful as an
accepted one here, because both prove the host is reachable. Silence on every
probed port is reported as ``unresponsive`` rather than "down": a firewall can
drop the probes of a host that is up, so the scanner only states what it
observed (AGENTS.md §8.2).
"""

import errno
import ipaddress
import socket
from dataclasses import dataclass
from typing import Literal

from discovery.dns import resolve_ipv4

# A TCP connect attempt is used instead of ICMP/raw sockets so discovery works
# with the same unprivileged socket API as the port probes and only in IPv4.
DEFAULT_DISCOVERY_PORTS = (22, 80, 443)
MAX_DISCOVERY_HOSTS = 1024

HostState = Literal["up", "unresponsive"]

# File-descriptor exhaustion describes the scanner, not the target. It is
# re-raised so the orchestrator can report an actionable error instead of
# mislabeling every host as unresponsive (AGENTS.md §4.2).
_FILE_DESCRIPTOR_ERRNOS = frozenset({errno.EMFILE, errno.ENFILE})


@dataclass(frozen=True)
class HostResult:
    """Observed reachability of one IPv4 host with the evidence that supports it."""

    host: str
    state: HostState
    port: int | None = None
    evidence: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.host, str) or not self.host.strip():
            raise ValueError("host cannot be empty")
        if self.state not in {"up", "unresponsive"}:
            raise ValueError(f"unsupported host state: {self.state}")
        if self.port is not None and (
            isinstance(self.port, bool)
            or not isinstance(self.port, int)
            or not 1 <= self.port <= 65535
        ):
            raise ValueError(f"port must be between 1 and 65535: {self.port!r}")
        if not isinstance(self.evidence, str) or not self.evidence.strip():
            raise ValueError("evidence cannot be empty")


def expand_target(
    target: str, max_hosts: int = MAX_DISCOVERY_HOSTS
) -> tuple[str, ...]:
    """Expand an IPv4 address, hostname or CIDR into the hosts to probe.

    Network and broadcast addresses are excluded for prefixes that have them
    (as ``ipaddress.IPv4Network.hosts`` does). Hostnames use the system
    resolver and keep only IPv4 records, mirroring the port-scan path.

    Raises ``ValueError`` for an invalid network or a range larger than
    ``max_hosts`` (guard against accidental scans of very large blocks) and
    propagates resolver errors for hostnames.
    """
    if max_hosts < 1:
        raise ValueError("max_hosts must be at least 1")

    if "/" in target:
        try:
            network = ipaddress.IPv4Network(target, strict=False)
        except ValueError as exc:
            raise ValueError(f"invalid IPv4 network: {target}") from exc
    else:
        try:
            network = ipaddress.IPv4Network(target)
        except ValueError:
            resolved = resolve_ipv4(target)
            if len(resolved) > max_hosts:
                raise ValueError(
                    f"target {target} resolves to {len(resolved)} hosts; the "
                    f"discovery limit is {max_hosts} hosts per run"
                )
            return resolved

    usable = (
        network.num_addresses - 2 if network.prefixlen <= 30 else network.num_addresses
    )
    if usable > max_hosts:
        raise ValueError(
            f"target {target} contains {usable} hosts; the discovery limit is "
            f"{max_hosts} hosts per run"
        )
    return tuple(str(host) for host in network.hosts())


def discover_host(
    host: str,
    ports: tuple[int, ...] = DEFAULT_DISCOVERY_PORTS,
    timeout: float = 1.0,
) -> HostResult:
    """Probe one host on the given TCP ports and classify its reachability.

    Ports are tried in order and stop at the first proof of reachability
    (accept or RST). If every port times out or fails, the host is reported as
    ``unresponsive`` with the observed evidence; this is not proof that the
    host is down.
    """
    checked_ports = tuple(ports)
    if not checked_ports:
        raise ValueError("at least one discovery port is required")

    last_observation = ""
    for port in checked_ports:
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return HostResult(host, "up", port, f"TCP/{port} open")
        except ConnectionRefusedError:
            return HostResult(host, "up", port, f"TCP/{port} closed (RST)")
        except (socket.timeout, TimeoutError):
            last_observation = f"TCP/{port} timeout"
        except OSError as exc:
            if exc.errno in _FILE_DESCRIPTOR_ERRNOS:
                raise
            detail = f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__
            last_observation = f"TCP/{port} {detail}"

    evidence = (
        f"no reachability signal from TCP ports "
        f"{', '.join(str(port) for port in checked_ports)}"
    )
    if last_observation:
        evidence = f"{evidence}; last observation: {last_observation}"
    return HostResult(host, "unresponsive", evidence=evidence)
