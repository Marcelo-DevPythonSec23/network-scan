"""Command-line argument parsing and validation."""

import argparse
import ipaddress
import math
import re
import sys


DEFAULT_CONCURRENCY = 10
MAX_CONCURRENCY = 128


def _target(value: str) -> str:
    """Accept an IPv4 literal or hostname; reject URLs and IPv6 for this MVP."""
    try:
        return str(ipaddress.IPv4Address(value))
    except ipaddress.AddressValueError:
        pass

    hostname = value[:-1] if value.endswith(".") else value
    labels = hostname.split(".")
    looks_like_ipv4 = len(labels) == 4 and all(label.isdecimal() for label in labels)
    valid_hostname = (
        bool(hostname)
        and len(hostname) <= 253
        and all(
            len(label) <= 63
            and re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?", label)
            for label in labels
        )
    )
    if looks_like_ipv4 or not valid_hostname:
        raise argparse.ArgumentTypeError(
            "target must be an IPv4 address or hostname; URLs and IPv6 are not accepted"
        )
    return value


def _positive_float(value: str) -> float:
    try:
        number = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("timeout must be a number") from exc
    if not math.isfinite(number) or number <= 0:
        raise argparse.ArgumentTypeError(
            "timeout must be a finite number greater than zero"
        )
    return number


def _concurrency(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("concurrency must be an integer") from exc
    if not 1 <= number <= MAX_CONCURRENCY:
        raise argparse.ArgumentTypeError(
            f"concurrency must be between 1 and {MAX_CONCURRENCY}"
        )
    return number


def _ipv4_address(value: str) -> str:
    try:
        return str(ipaddress.IPv4Address(value))
    except ipaddress.AddressValueError as exc:
        raise argparse.ArgumentTypeError("address must be an IPv4 address") from exc


def _port(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("port must be an integer") from exc
    if not 1 <= number <= 65535:
        raise argparse.ArgumentTypeError("port must be between 1 and 65535")
    return number


def _source_port(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("source port must be an integer") from exc
    if not 0 <= number <= 65535:
        raise argparse.ArgumentTypeError("source port must be between 0 and 65535")
    return number


def _add_communication_timeouts(
    parser: argparse.ArgumentParser, *, tcp: bool
) -> None:
    parser.add_argument(
        "--timeout", type=_positive_float, default=30.0,
        help="Fallback timeout for connect/receive phases (default: 30)",
    )
    if tcp:
        parser.add_argument(
            "--connect-timeout", type=_positive_float,
            help="TCP connect/accept timeout (overrides --timeout)",
        )
    parser.add_argument(
        "--receive-timeout", type=_positive_float,
        help="Session inactivity timeout (overrides --timeout)",
    )


def _parse_scan_args(arguments: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Scan TCP or UDP ports on an IPv4 address or hostname.",
        epilog=(
            "Communication commands: connect HOST PORT, listen PORT, "
            "udp-connect HOST PORT, udp-listen PORT. "
            "Use 'COMMAND --help' for command options."
        ),
    )
    parser.add_argument(
        "target", nargs="?", type=_target, help="IPv4 address or hostname (not a URL)"
    )
    parser.add_argument(
        "-p", "--port", type=int, help="Port to scan (defaults to the common port list)"
    )
    parser.add_argument(
        "-t", "--timeout", type=_positive_float, default=1.0,
        help="Timeout in seconds (default: 1)",
    )
    parser.add_argument(
        "--concurrency", type=_concurrency, default=DEFAULT_CONCURRENCY,
        metavar="N",
        help=f"Maximum concurrent probes, 1-{MAX_CONCURRENCY} (default: {DEFAULT_CONCURRENCY})",
    )
    parser.add_argument(
        "-m", "--mode", choices=("tcp", "udp"), default="tcp",
        help="Protocol to scan (default: tcp)",
    )
    parser.add_argument(
        "--profile", default="default",
        help="Local port profile to scan (default: default)",
    )
    parser.add_argument(
        "--update-knowledge", action="store_true",
        help="Download and update the local IANA port knowledge database",
    )
    parser.add_argument(
        "--os-fingerprint", action="store_true",
        help="Show an OS assessment when available (current probes provide no OS evidence)",
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="Show probe details")

    args = parser.parse_args(arguments)
    if args.update_knowledge:
        if args.target is not None:
            parser.error("do not provide a target with --update-knowledge")
        if args.port is not None:
            parser.error("--port cannot be used with --update-knowledge")
        if args.os_fingerprint:
            parser.error("--os-fingerprint cannot be used with --update-knowledge")
    elif args.target is None:
        parser.error("target is required unless --update-knowledge is used")
    if args.port is not None and not 1 <= args.port <= 65535:
        parser.error("port must be between 1 and 65535")
    return args


def _parse_communication_args(arguments: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="main.py",
        description="Exchange raw bytes over a basic IPv4 TCP or UDP session.",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    tcp_client = commands.add_parser("connect", help="connect to a TCP endpoint")
    tcp_client.add_argument("host", type=_target, help="IPv4 address or hostname")
    tcp_client.add_argument("port", type=_port)
    _add_communication_timeouts(tcp_client, tcp=True)
    tcp_client.add_argument("--source-address", type=_ipv4_address)
    tcp_client.add_argument(
        "--source-port", type=_source_port,
        help="local source port (ports 1-1023 require root or CAP_NET_BIND_SERVICE)",
    )

    tcp_server = commands.add_parser("listen", help="accept one TCP client")
    tcp_server.add_argument("port", type=_port)
    tcp_server.add_argument(
        "--bind-address", type=_ipv4_address, default="127.0.0.1",
        help="local IPv4 address (default: 127.0.0.1)",
    )
    _add_communication_timeouts(tcp_server, tcp=True)

    udp_client = commands.add_parser("udp-connect", help="send datagrams to a UDP peer")
    udp_client.add_argument("host", type=_target, help="IPv4 address or hostname")
    udp_client.add_argument("port", type=_port)
    _add_communication_timeouts(udp_client, tcp=False)
    udp_client.add_argument("--source-address", type=_ipv4_address)
    udp_client.add_argument(
        "--source-port", type=_source_port,
        help="local source port (ports 1-1023 require root or CAP_NET_BIND_SERVICE)",
    )

    udp_server = commands.add_parser("udp-listen", help="receive and reply to UDP datagrams")
    udp_server.add_argument("port", type=_port)
    udp_server.add_argument(
        "--bind-address", type=_ipv4_address, default="127.0.0.1",
        help="local IPv4 address (default: 127.0.0.1)",
    )
    _add_communication_timeouts(udp_server, tcp=False)
    for command_parser in (tcp_client, tcp_server, udp_client, udp_server):
        command_parser.add_argument("-v", "--verbose", action="store_true")
    return parser.parse_args(arguments)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse a communication subcommand or the backwards-compatible scan CLI."""
    arguments = list(sys.argv[1:] if argv is None else argv)
    communication_commands = {"connect", "listen", "udp-connect", "udp-listen"}
    if arguments and arguments[0] in communication_commands:
        return _parse_communication_args(arguments)
    return _parse_scan_args(arguments)
