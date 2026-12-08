"""IPv4 address resolution for validated scanner targets."""

import ipaddress
import socket


def resolve_ipv4(target: str) -> tuple[str, ...]:
    """Return unique IPv4 addresses for an IPv4 target or DNS hostname.

    The system resolver is used, so DNS behavior follows the host operating
    system configuration. IPv6 records are intentionally excluded in this MVP.
    Raises ``socket.gaierror`` when a hostname cannot be resolved.
    """
    try:
        return (str(ipaddress.IPv4Address(target)),)
    except ipaddress.AddressValueError:
        pass

    records = socket.getaddrinfo(
        target,
        None,
        family=socket.AF_INET,
        type=socket.SOCK_STREAM,
    )
    # Keep resolver order, but avoid scanning duplicate addresses repeatedly.
    addresses = tuple(dict.fromkeys(str(record[4][0]) for record in records))
    if not addresses:
        raise socket.gaierror(f"no IPv4 addresses found for {target}")
    return addresses
