"""Command-line argument parsing and validation."""

import argparse
import ipaddress
import math
import re
import sys

from CLI.output import OUTPUT_FORMATS
from discovery.hosts import DEFAULT_DISCOVERY_PORTS
from fingerprint.http import DEFAULT_HTTP_PORTS, MAX_HTTP_PATH, MAX_HTTP_TIMEOUT
from fingerprint.service import DEFAULT_SERVICE_PORTS, MAX_SERVICE_TIMEOUT
from knowledge.models import MAX_PROFILE_NAME_LENGTH, PROFILE_NAME_PATTERN
from knowledge.vuln_models import EXPLOITATION_STATUSES, SEVERITIES, VERIFICATION_STATUSES


DEFAULT_CONCURRENCY = 10
MAX_CONCURRENCY = 128
MAX_DISCOVERY_PORTS = 32
MAX_DISCOVERY_TIMEOUT = 300.0


def _target(value: str) -> str:
    """Accept IPv4/hostname, normalizing FQDN dots; reject URLs and IPv6."""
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
    return hostname


def _discovery_target(value: str) -> str:
    """Accept an IPv4 address, hostname or IPv4 CIDR for host discovery."""
    if "/" in value:
        try:
            return str(ipaddress.IPv4Network(value, strict=False))
        except ValueError as exc:
            raise argparse.ArgumentTypeError(
                "discovery target must be an IPv4 address, hostname or IPv4 CIDR"
            ) from exc
    return _target(value)


def _port_list(value: str) -> tuple[int, ...]:
    """Parse a comma-separated port list, preserving order and removing repeats."""
    parts = [part.strip() for part in value.split(",")]
    if any(not part for part in parts):
        raise argparse.ArgumentTypeError(
            "ports must be a comma-separated list of port numbers"
        )
    ports: list[int] = []
    for part in parts:
        port = _port(part)
        if port not in ports:
            ports.append(port)
    if len(ports) > MAX_DISCOVERY_PORTS:
        raise argparse.ArgumentTypeError(
            f"accepts at most {MAX_DISCOVERY_PORTS} ports"
        )
    return tuple(ports)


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


def _discovery_timeout(value: str) -> float:
    """Reject discovery timeouts that could hold sockets for too long (SEC2-001)."""
    number = _positive_float(value)
    if number > MAX_DISCOVERY_TIMEOUT:
        raise argparse.ArgumentTypeError(
            f"timeout must be at most {MAX_DISCOVERY_TIMEOUT:g} seconds"
        )
    return number


def _service_timeout(value: str) -> float:
    """Bound the time a banner probe may hold its socket."""
    number = _positive_float(value)
    if number > MAX_SERVICE_TIMEOUT:
        raise argparse.ArgumentTypeError(
            f"timeout must be at most {MAX_SERVICE_TIMEOUT:g} seconds"
        )
    return number


def _http_timeout(value: str) -> float:
    """Bound the time an HTTP observation may hold its socket."""
    number = _positive_float(value)
    if number > MAX_HTTP_TIMEOUT:
        raise argparse.ArgumentTypeError(
            f"timeout must be at most {MAX_HTTP_TIMEOUT:g} seconds"
        )
    return number


def _add_output_format(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--format", choices=OUTPUT_FORMATS, default="text",
        help=(
            "result format (default: text). json/csv print machine-readable "
            "results to stdout and keep diagnostics on stderr"
        ),
    )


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


def _profile_name(value: str) -> str:
    if not 1 <= len(value) <= MAX_PROFILE_NAME_LENGTH or not PROFILE_NAME_PATTERN.fullmatch(value):
        raise argparse.ArgumentTypeError(
            "profile name must start and end with a letter or digit, contain only "
            "letters, digits, '_' or '-', and be at most "
            f"{MAX_PROFILE_NAME_LENGTH} characters"
        )
    return value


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
            "Commands: discover TARGET, services TARGET, http TARGET, profiles, "
            "knowledge, connect HOST PORT, listen PORT, udp-connect HOST PORT, "
            "udp-listen PORT. Use 'COMMAND --help' for command options."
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
        help="Show a passive TCP OS assessment for each resolved address",
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="Show probe details")
    _add_output_format(parser)

    args = parser.parse_args(arguments)
    if args.update_knowledge:
        if args.target is not None:
            parser.error("do not provide a target with --update-knowledge")
        if args.port is not None:
            parser.error("--port cannot be used with --update-knowledge")
        if args.os_fingerprint:
            parser.error("--os-fingerprint cannot be used with --update-knowledge")
        if args.format != "text":
            parser.error("--format cannot be used with --update-knowledge")
    elif args.target is None:
        parser.error("target is required unless --update-knowledge is used")
    if args.port is not None and not 1 <= args.port <= 65535:
        parser.error("port must be between 1 and 65535")
    if args.os_fingerprint and args.format != "text":
        parser.error("--os-fingerprint is only available with --format text")
    return args


def _parse_communication_args(arguments: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="main.py",
        description="Exchange raw bytes over a basic IPv4 TCP or UDP session.",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    discovery = commands.add_parser(
        "discover",
        help="discover reachable IPv4 hosts using TCP probes",
        description=(
            "Discover reachable IPv4 hosts in an address, hostname or CIDR "
            "block. A refused connection proves the host is reachable."
        ),
    )
    discovery.add_argument(
        "target", type=_discovery_target,
        help="IPv4 address, hostname or IPv4 CIDR (at most 1024 addresses)",
    )
    discovery.add_argument(
        "--ports", type=_port_list, default=DEFAULT_DISCOVERY_PORTS,
        metavar="PORTS",
        help=(
            "comma-separated TCP ports used as reachability signals "
            f"(default: {','.join(str(port) for port in DEFAULT_DISCOVERY_PORTS)})"
        ),
    )
    discovery.add_argument(
        "--timeout", type=_discovery_timeout, default=1.0,
        help=(
            "timeout per probe in seconds (default: 1; at most "
            f"{MAX_DISCOVERY_TIMEOUT:g})"
        ),
    )
    discovery.add_argument(
        "--concurrency", type=_concurrency, default=DEFAULT_CONCURRENCY,
        metavar="N",
        help=(
            f"maximum concurrent hosts, 1-{MAX_CONCURRENCY} "
            f"(default: {DEFAULT_CONCURRENCY})"
        ),
    )
    discovery.add_argument(
        "-v", "--verbose",
        action="store_true", help="also show hosts that did not respond",
    )
    _add_output_format(discovery)

    profiles = commands.add_parser(
        "profiles",
        help="list and administer local port profiles",
        description=(
            "List, inspect and edit the local port profiles stored in SQLite. "
            "Built-in profiles can be edited but not deleted."
        ),
    )
    profile_commands = profiles.add_subparsers(
        dest="profile_action", required=True
    )
    profile_commands.add_parser(
        "list", help="list profiles with their tcp/udp port counts"
    )
    profile_show = profile_commands.add_parser(
        "show", help="show the ports of one profile"
    )
    profile_show.add_argument("name", type=_profile_name)
    profile_create = profile_commands.add_parser(
        "create", help="create an empty profile"
    )
    profile_create.add_argument("name", type=_profile_name)
    profile_delete = profile_commands.add_parser(
        "delete", help="delete a profile that is not built in"
    )
    profile_delete.add_argument("name", type=_profile_name)
    for action, help_text in (
        ("add", "add a port to a profile"),
        ("remove", "remove a port from a profile"),
    ):
        port_command = profile_commands.add_parser(action, help=help_text)
        port_command.add_argument("name", type=_profile_name)
        port_command.add_argument("protocol", choices=("tcp", "udp"))
        port_command.add_argument("port", type=_port)

    knowledge = commands.add_parser(
        "knowledge",
        help="inspect local port records",
        description="Inspect the local service/port records learned from IANA.",
    )
    knowledge_commands = knowledge.add_subparsers(
        dest="knowledge_action", required=True
    )
    knowledge_lookup = knowledge_commands.add_parser(
        "lookup", help="show local service records for a port"
    )
    knowledge_lookup.add_argument("port", type=_port)
    knowledge_lookup.add_argument("protocol", choices=("tcp", "udp"))

    services = commands.add_parser(
        "services",
        help="identify TCP services from observed banners",
        description=(
            "Connect to TCP ports, read the initial banner without sending an "
            "application request, and report a service candidate with its "
            "evidence and confidence. No banner is reported as unidentified, "
            "not as 'no service'."
        ),
    )
    services.add_argument(
        "target", type=_target, help="IPv4 address or hostname (not a URL)"
    )
    services.add_argument(
        "--ports", type=_port_list, default=DEFAULT_SERVICE_PORTS,
        metavar="PORTS",
        help=(
            "comma-separated TCP ports (at most 32; default: "
            f"{','.join(str(port) for port in DEFAULT_SERVICE_PORTS)})"
        ),
    )
    services.add_argument(
        "--timeout", type=_service_timeout, default=2.0,
        help=(
            "connect/read timeout in seconds (default: 2; at most "
            f"{MAX_SERVICE_TIMEOUT:g})"
        ),
    )
    services.add_argument(
        "--concurrency", type=_concurrency, default=DEFAULT_CONCURRENCY,
        metavar="N",
        help=(
            f"maximum concurrent probes, 1-{MAX_CONCURRENCY} "
            f"(default: {DEFAULT_CONCURRENCY})"
        ),
    )
    services.add_argument(
        "-v", "--verbose", action="store_true",
        help=(
            "also show the limitations of each identification "
            "(evidence is always shown)"
        ),
    )
    _add_output_format(services)

    http = commands.add_parser(
        "http",
        help="observe HTTP/HTTPS response heads",
        description=(
            "Send one HEAD request, read only the response head and report the "
            "status, selected headers and, for HTTPS, the observed TLS "
            "parameters. Redirects are not followed, bodies are not read and "
            "TLS certificate chains are not validated."
        ),
    )
    http.add_argument(
        "target", type=_target, help="IPv4 address or hostname (not a URL)"
    )
    http.add_argument(
        "--scheme", choices=("http", "https"), default="http",
        help="application protocol to speak (default: http; never inferred from the port)",
    )
    http.add_argument(
        "--ports", type=_port_list, default=None, metavar="PORTS",
        help=(
            "comma-separated TCP ports (at most 32; default: "
            f"{DEFAULT_HTTP_PORTS[0]} for http, {DEFAULT_HTTP_PORTS[1]} for https)"
        ),
    )
    http.add_argument(
        "--path", default="/",
        help=f"request target path (default: /; at most {MAX_HTTP_PATH} characters)",
    )
    http.add_argument(
        "--timeout", type=_http_timeout, default=5.0,
        help=(
            "connect/read timeout in seconds (default: 5; at most "
            f"{MAX_HTTP_TIMEOUT:g})"
        ),
    )
    http.add_argument(
        "--concurrency", type=_concurrency, default=DEFAULT_CONCURRENCY,
        metavar="N",
        help=(
            f"maximum concurrent probes, 1-{MAX_CONCURRENCY} "
            f"(default: {DEFAULT_CONCURRENCY})"
        ),
    )
    http.add_argument(
        "-v", "--verbose", action="store_true",
        help="also show response headers, TLS details and limitations",
    )
    _add_output_format(http)

    topology = commands.add_parser(
        "topology",
        help="build and show a network topology graph",
        description=(
            "Correlate host discovery, port scan, service identification and "
            "OS fingerprinting results into a logical topology graph. Assets "
            "(hosts/ports) are nodes; relationships (hosts-service, same-network, "
            "shares-os) are edges. Results can be shown as text or exported as "
            "JSON/CSV."
        ),
    )
    topology.add_argument(
        "target", type=_target, help="IPv4 address or hostname (not a URL)"
    )
    topology.add_argument(
        "--ports", type=_port_list, default=None, metavar="PORTS",
        help=(
            "comma-separated TCP ports to probe (at most 32; default: "
            "the ports from the default profile)"
        ),
    )
    topology.add_argument(
        "--timeout", type=_discovery_timeout, default=1.0,
        help=(
            "connect/read timeout in seconds (default: 1; at most "
            f"{MAX_DISCOVERY_TIMEOUT:g})"
        ),
    )
    topology.add_argument(
        "--concurrency", type=_concurrency, default=DEFAULT_CONCURRENCY,
        metavar="N",
        help=(
            f"maximum concurrent probes, 1-{MAX_CONCURRENCY} "
            f"(default: {DEFAULT_CONCURRENCY})"
        ),
    )
    topology.add_argument(
        "--include-services", action="store_true",
        help="also run service identification on discovered open ports",
    )
    topology.add_argument(
        "--include-os-fingerprint", action="store_true",
        help="also run passive OS fingerprinting on discovered hosts",
    )
    topology.add_argument(
        "-v", "--verbose", action="store_true",
        help="show all relationships including low-confidence ones",
    )
    _add_output_format(topology)

    security = commands.add_parser(
        "security",
        help="run passive security assessment checks",
        description=(
            "Run passive security assessment checks on scan, service "
            "identification and HTTP observation results. Checks cover "
            "unencrypted protocols, unidentified open ports, non-standard "
            "service ports, HTTPS without certificate validation and outdated "
            "software versions. No exploitation or active testing is performed."
        ),
    )
    security.add_argument(
        "target", type=_target, help="IPv4 address or hostname (not a URL)"
    )
    security.add_argument(
        "--ports", type=_port_list, default=None, metavar="PORTS",
        help=(
            "comma-separated TCP ports to assess (at most 32; default: "
            "the ports from the default profile)"
        ),
    )
    security.add_argument(
        "--timeout", type=_discovery_timeout, default=2.0,
        help=(
            "connect/read timeout in seconds (default: 2; at most "
            f"{MAX_DISCOVERY_TIMEOUT:g})"
        ),
    )
    security.add_argument(
        "--concurrency", type=_concurrency, default=DEFAULT_CONCURRENCY,
        metavar="N",
        help=(
            f"maximum concurrent probes, 1-{MAX_CONCURRENCY} "
            f"(default: {DEFAULT_CONCURRENCY})"
        ),
    )
    security.add_argument(
        "--include-http", action="store_true",
        help="also run HTTP/HTTPS observation on ports 80/443",
    )
    security.add_argument(
        "--include-os-fingerprint", action="store_true",
        help="also run passive OS fingerprinting on discovered hosts",
    )
    security.add_argument(
        "-v", "--verbose", action="store_true",
        help="show all findings including informational ones",
    )
    _add_output_format(security)

    plugins = commands.add_parser(
        "plugins",
        help="manage and run scripts/plugins",
        description=(
            "List, inspect and run scripts/plugins. Plugins are Python modules "
            "that expose a manifest and a run function. Execution is controlled "
            "with permissions, timeouts and failure isolation."
        ),
    )
    plugin_cmd = plugins.add_subparsers(dest="plugin_command")

    plugin_list = plugin_cmd.add_parser(
        "list",
        help="list available plugins",
    )
    plugin_list.add_argument(
        "--category", choices=("discovery", "audit", "vuln", "auth_audit", "protocol", "forensics", "intrusive"),
        help="filter plugins by category",
    )

    plugin_cmd.add_parser(
        "categories",
        help="list plugin categories",
    )

    plugin_run = plugin_cmd.add_parser(
        "run",
        help="run a plugin",
    )
    plugin_run.add_argument(
        "identifier", help="plugin identifier",
    )
    plugin_run.add_argument(
        "--param", action="append", default=[], metavar="KEY=VALUE",
        help="plugin parameter (can be repeated)",
    )
    plugin_run.add_argument(
        "--authorized", action="store_true",
        help="grant authorization for authorization-required categories",
    )
    plugin_run.add_argument(
        "--permission", action="append", default=[], metavar="PERM",
        help="grant permission (can be repeated)",
    )
    plugin_run.add_argument(
        "--timeout", type=float,
        help="execution timeout in seconds",
    )
    plugin_run.add_argument(
        "-v", "--verbose", action="store_true",
        help="show detailed plugin output",
    )
    _add_output_format(plugins)

    traffic = commands.add_parser(
        "traffic",
        help="read and analyze PCAP/PCAPNG capture files",
        description=(
            "Read PCAP/PCAPNG capture files, decode network protocols "
            "(Ethernet, IPv4, TCP, UDP, DNS, HTTP), reconstruct flows, "
            "generate debugging indicators and produce traffic statistics. "
            "Live capture requires root privileges for raw sockets."
        ),
    )
    traffic_cmd = traffic.add_subparsers(dest="traffic_command")

    traffic_read = traffic_cmd.add_parser(
        "read",
        help="read and display packets from a PCAP/PCAPNG file",
    )
    traffic_read.add_argument(
        "file", help="path to capture file (PCAP/PCAPNG)",
    )
    traffic_read.add_argument(
        "--limit", type=int, default=0, metavar="N",
        help="maximum number of packets to display (0 = all)",
    )
    traffic_read.add_argument(
        "--host", help="filter by host IP address",
    )
    traffic_read.add_argument(
        "--port", type=int, help="filter by TCP/UDP port",
    )
    traffic_read.add_argument(
        "--protocol", choices=("tcp", "udp", "dns", "http"),
        help="filter by protocol",
    )
    traffic_read.add_argument(
        "--contains", metavar="TEXT",
        help="filter packets whose raw payload/decoded text contains TEXT (case-insensitive)",
    )
    traffic_read.add_argument(
        "--filter", metavar="EXPR",
        help="simple reusable filter expression (e.g. 'tcp host=10.0.0.1 port=80 contains=GET')",
    )
    traffic_read.add_argument(
        "-v", "--verbose", action="store_true",
        help="show full packet details",
    )
    _add_output_format(traffic_read)

    traffic_stats = traffic_cmd.add_parser(
        "stats",
        help="show traffic statistics from a capture file",
    )
    traffic_stats.add_argument(
        "file", help="path to capture file (PCAP/PCAPNG)",
    )
    traffic_stats.add_argument("--host", help="filter by host IP address")
    traffic_stats.add_argument("--port", type=int, help="filter by TCP/UDP port")
    traffic_stats.add_argument(
        "--protocol", choices=("tcp", "udp", "dns", "http"),
        help="filter by protocol",
    )
    traffic_stats.add_argument("--contains", metavar="TEXT", help="filter packets whose payload contains TEXT (case-insensitive)")
    traffic_stats.add_argument("--filter", metavar="EXPR", help="simple reusable filter expression (e.g. 'tcp host=10.0.0.1 port=80 contains=GET')")
    _add_output_format(traffic_stats)

    traffic_flows = traffic_cmd.add_parser(
        "flows",
        help="reconstruct network flows from a capture file",
    )
    traffic_flows.add_argument("file", help="path to capture file (PCAP/PCAPNG)")
    traffic_flows.add_argument("--host", help="filter by host IP address")
    traffic_flows.add_argument("--port", type=int, help="filter by TCP/UDP port")
    traffic_flows.add_argument(
        "--protocol", choices=("tcp", "udp", "dns", "http"),
        help="filter by protocol",
    )
    traffic_flows.add_argument("--contains", metavar="TEXT", help="filter packets whose payload contains TEXT (case-insensitive)")
    traffic_flows.add_argument("--filter", metavar="EXPR", help="simple reusable filter expression (e.g. 'tcp host=10.0.0.1 port=80 contains=GET')")
    traffic_flows.add_argument(
        "--limit", type=int, default=0, metavar="N",
        help="maximum number of flows to display (0 = all)",
    )
    _add_output_format(traffic_flows)

    traffic_debug = traffic_cmd.add_parser(
        "debug",
        help="analyze a capture for debugging indicators and anomalies",
    )
    traffic_debug.add_argument("file", help="path to capture file (PCAP/PCAPNG)")
    traffic_debug.add_argument("--host", help="filter by host IP address")
    traffic_debug.add_argument("--port", type=int, help="filter by TCP/UDP port")
    traffic_debug.add_argument(
        "--protocol", choices=("tcp", "udp", "dns", "http"),
        help="filter by protocol",
    )
    traffic_debug.add_argument("--contains", metavar="TEXT", help="filter packets whose payload contains TEXT (case-insensitive)")
    traffic_debug.add_argument("--filter", metavar="EXPR", help="simple reusable filter expression (e.g. 'tcp host=10.0.0.1 port=80 contains=GET')")
    traffic_debug.add_argument(
        "--limit", type=int, default=0, metavar="N",
        help="maximum number of findings to display (0 = all)",
    )
    _add_output_format(traffic_debug)

    traffic_timeline = traffic_cmd.add_parser(
        "timeline",
        help="show packet timeline buckets from a capture file",
    )
    traffic_timeline.add_argument("file", help="path to capture file (PCAP/PCAPNG)")
    traffic_timeline.add_argument("--host", help="filter by host IP address")
    traffic_timeline.add_argument("--port", type=int, help="filter by TCP/UDP port")
    traffic_timeline.add_argument("--protocol", choices=("tcp", "udp", "dns", "http", "tls"), help="filter by protocol")
    traffic_timeline.add_argument("--contains", metavar="TEXT", help="filter packets whose payload contains TEXT (case-insensitive)")
    traffic_timeline.add_argument("--filter", metavar="EXPR", help="simple reusable filter expression (e.g. 'tcp host=10.0.0.1 port=80 contains=GET')")
    traffic_timeline.add_argument("--bucket-seconds", type=int, default=1, metavar="N", help="timeline bucket size in seconds (default: 1)")
    traffic_timeline.add_argument("--limit", type=int, default=0, metavar="N", help="maximum number of buckets to display (0 = all)")
    _add_output_format(traffic_timeline)

    traffic_export = traffic_cmd.add_parser(
        "export",
        help="export a traceable traffic analysis report (flows/findings/timeline)",
    )
    traffic_export.add_argument("file", help="path to capture file (PCAP/PCAPNG)")
    traffic_export.add_argument("--host", help="filter by host IP address")
    traffic_export.add_argument("--port", type=int, help="filter by TCP/UDP port")
    traffic_export.add_argument("--protocol", choices=("tcp", "udp", "dns", "http", "tls"), help="filter by protocol")
    traffic_export.add_argument("--contains", metavar="TEXT", help="filter packets whose payload contains TEXT (case-insensitive)")
    traffic_export.add_argument("--filter", metavar="EXPR", help="simple reusable filter expression (e.g. 'tcp host=10.0.0.1 port=80 contains=GET')")
    traffic_export.add_argument("--bucket-seconds", type=int, default=1, metavar="N", help="timeline bucket size in seconds (default: 1)")
    traffic_export.add_argument("--limit", type=int, default=0, metavar="N", help="maximum number of flows/findings to include (0 = all)")
    traffic_export.add_argument("--output", metavar="FILE", help="write report to file (also prints to stdout)")
    _add_output_format(traffic_export)

    traffic_follow = traffic_cmd.add_parser(
        "follow",
        help="reconstruct a TCP stream heuristically (traceable, best-effort)",
    )
    traffic_follow.add_argument("file", help="path to capture file (PCAP/PCAPNG)")
    traffic_follow.add_argument("--flow", metavar="KEY", help="flow key (e.g. tcp:1.1.1.1:123->2.2.2.2:80)")
    traffic_follow.add_argument("--host", help="filter by host IP address")
    traffic_follow.add_argument("--port", type=int, help="filter by TCP/UDP port")
    traffic_follow.add_argument("--contains", metavar="TEXT", help="filter packets whose payload contains TEXT (case-insensitive)")
    traffic_follow.add_argument("--filter", metavar="EXPR", help="simple reusable filter expression (e.g. 'tcp host=10.0.0.1 port=80 contains=GET')")
    traffic_follow.add_argument("--limit", type=int, default=0, metavar="N", help="maximum number of streams to show (0 = all)")
    _add_output_format(traffic_follow)

    traffic_live = traffic_cmd.add_parser(
        "live",
        help="capture live traffic (requires root privileges)",
    )
    traffic_live.add_argument(
        "--interface", help="network interface name",
    )
    traffic_live.add_argument(
        "--timeout", type=float, default=10.0,
        help="capture duration in seconds (default: 10)",
    )
    traffic_live.add_argument(
        "--max-packets", type=int, default=1000,
        help="maximum number of packets to capture (default: 1000)",
    )
    traffic_live.add_argument(
        "--output", metavar="FILE", help="save captured packets to a PCAP file and write a .manifest.json session file",
    )

    traffic_interfaces = traffic_cmd.add_parser(
        "interfaces",
        help="list local network interfaces available for capture selection",
    )
    _add_output_format(traffic_interfaces)

    traffic_backends = traffic_cmd.add_parser(
        "backends",
        help="show available traffic parsing/capture backends (python/libpcap)",
    )
    _add_output_format(traffic_backends)

    vuln = commands.add_parser(
        "vuln",
        help="run passive vulnerability assessment checks",
        description=(
            "Run passive vulnerability assessment checks on scan, service "
            "identification, HTTP observation and OS fingerprinting results. "
            "Checks cover outdated software, obsolete TLS versions, exposed "
            "administration interfaces, service version disclosure and HTTPS "
            "without certificate validation. No exploitation is performed."
        ),
    )
    vuln.add_argument(
        "target", type=_target, help="IPv4 address or hostname (not a URL)"
    )
    vuln.add_argument(
        "--ports", type=_port_list, default=None, metavar="PORTS",
        help=(
            "comma-separated TCP ports to assess (at most 32; default: "
            "the ports from the default profile)"
        ),
    )
    vuln.add_argument(
        "--timeout", type=_discovery_timeout, default=2.0,
        help=(
            "connect/read timeout in seconds (default: 2; at most "
            f"{MAX_DISCOVERY_TIMEOUT:g})"
        ),
    )
    vuln.add_argument(
        "--concurrency", type=_concurrency, default=DEFAULT_CONCURRENCY,
        metavar="N",
        help=(
            f"maximum concurrent probes, 1-{MAX_CONCURRENCY} "
            f"(default: {DEFAULT_CONCURRENCY})"
        ),
    )
    vuln.add_argument(
        "--include-http", action="store_true",
        help="also run HTTP/HTTPS observation on ports 80/443",
    )
    vuln.add_argument(
        "--include-os-fingerprint", action="store_true",
        help="also run passive OS fingerprinting on discovered hosts",
    )
    vuln.add_argument(
        "-v", "--verbose", action="store_true",
        help="show all vulnerabilities including informational ones",
    )
    _add_output_format(vuln)

    report = commands.add_parser(
        "report",
        help="generate technical reports and inventory",
        description=(
            "Generate technical reports consolidating results from multiple "
            "scanner executions. Includes asset inventory, findings summary, "
            "vulnerability summary and execution history."
        ),
    )
    report_cmd = report.add_subparsers(dest="report_command")

    report_generate = report_cmd.add_parser(
        "generate",
        help="generate a technical report",
    )
    report_generate.add_argument(
        "--report-id", default="report-1",
        help="report identifier (default: report-1)",
    )
    report_generate.add_argument(
        "--title", default="Network Scanner Technical Report",
        help="report title (default: 'Network Scanner Technical Report')",
    )
    report_generate.add_argument(
        "--target", type=_target,
        help="target to include in the report",
    )
    report_generate.add_argument(
        "--ports", type=_port_list, default=None, metavar="PORTS",
        help=(
            "comma-separated TCP ports to probe (at most 32; default: "
            "the ports from the default profile)"
        ),
    )
    report_generate.add_argument(
        "--timeout", type=_discovery_timeout, default=2.0,
        help=(
            "connect/read timeout in seconds (default: 2; at most "
            f"{MAX_DISCOVERY_TIMEOUT:g})"
        ),
    )
    report_generate.add_argument(
        "--concurrency", type=_concurrency, default=DEFAULT_CONCURRENCY,
        metavar="N",
        help=(
            f"maximum concurrent probes, 1-{MAX_CONCURRENCY} "
            f"(default: {DEFAULT_CONCURRENCY})"
        ),
    )
    report_generate.add_argument(
        "--include-http", action="store_true",
        help="also run HTTP/HTTPS observation on ports 80/443",
    )
    report_generate.add_argument(
        "--include-os-fingerprint", action="store_true",
        help="also run passive OS fingerprinting on discovered hosts",
    )
    report_generate.add_argument(
        "--include-security", action="store_true",
        help="also run security assessment checks",
    )
    report_generate.add_argument(
        "--include-vuln", action="store_true",
        help="also run vulnerability assessment checks",
    )
    report_generate.add_argument(
        "-v", "--verbose", action="store_true",
        help="show detailed report output",
    )
    _add_output_format(report_generate)

    report_inventory = report_cmd.add_parser(
        "inventory",
        help="show asset inventory summary",
    )
    report_inventory.add_argument(
        "--target", type=_target,
        help="target to include in the inventory",
    )
    report_inventory.add_argument(
        "--ports", type=_port_list, default=None, metavar="PORTS",
        help=(
            "comma-separated TCP ports to probe (at most 32; default: "
            "the ports from the default profile)"
        ),
    )
    report_inventory.add_argument(
        "--timeout", type=_discovery_timeout, default=2.0,
        help=(
            "connect/read timeout in seconds (default: 2; at most "
            f"{MAX_DISCOVERY_TIMEOUT:g})"
        ),
    )
    report_inventory.add_argument(
        "--concurrency", type=_concurrency, default=DEFAULT_CONCURRENCY,
        metavar="N",
        help=(
            f"maximum concurrent probes, 1-{MAX_CONCURRENCY} "
            f"(default: {DEFAULT_CONCURRENCY})"
        ),
    )
    _add_output_format(report_inventory)


    cve = commands.add_parser(
        "cve",
        help="query the network vulnerability intelligence base",
        description=(
            "List, show, search and summarize the locally stored network "
            "vulnerability intelligence records. Records were validated "
            "against primary sources; inferred data is never presented as "
            "official fact."
        ),
    )
    cve_cmd = cve.add_subparsers(dest="cve_command")

    cve_list = cve_cmd.add_parser(
        "list", help="list stored CVEs with pagination"
    )
    cve_list.add_argument(
        "--limit", type=int, default=20, metavar="N",
        help="records per page (1-100; default: 20)",
    )
    cve_list.add_argument(
        "--offset", type=int, default=0, metavar="N",
        help="records to skip (default: 0)",
    )
    cve_list.add_argument(
        "--sort", choices=("cve", "severity", "published_date", "cvss"),
        default="cve", help="sort order (default: cve)",
    )
    _add_output_format(cve_list)

    cve_show = cve_cmd.add_parser(
        "show", help="show one CVE in full"
    )
    cve_show.add_argument(
        "cve_id", metavar="CVE-ID",
        help="vulnerability identifier (e.g. CVE-2024-6387)",
    )
    cve_show.add_argument(
        "-v", "--verbose", action="store_true",
        help="also show detection methods and limitations",
    )
    _add_output_format(cve_show)

    cve_search = cve_cmd.add_parser(
        "search", help="search with combinable filters"
    )
    cve_search.add_argument(
        "keyword", nargs="?", metavar="KEYWORD",
        help="free-text keyword over name, description and CVE ID",
    )
    cve_search.add_argument("--product", help="filter by product")
    cve_search.add_argument("--vendor", help="filter by vendor")
    cve_search.add_argument("--category", help="filter by technical category")
    cve_search.add_argument("--protocol", help="filter by protocol")
    cve_search.add_argument(
        "--severity", choices=SEVERITIES, help="filter by severity"
    )
    cve_search.add_argument("--cwe", help="filter by CWE (e.g. CWE-416)")
    cve_search.add_argument("--year", help="filter by publication year")
    cve_search.add_argument(
        "--exploitation-status", choices=EXPLOITATION_STATUSES,
        help="filter by exploitation status",
    )
    cve_search.add_argument(
        "--verification-status", choices=VERIFICATION_STATUSES,
        help="filter by verification status",
    )
    cve_search.add_argument(
        "--limit", type=int, default=20, metavar="N",
        help="records per page (1-100; default: 20)",
    )
    cve_search.add_argument(
        "--offset", type=int, default=0, metavar="N",
        help="records to skip (default: 0)",
    )
    _add_output_format(cve_search)

    cve_stats = cve_cmd.add_parser(
        "stats", help="show base statistics"
    )
    _add_output_format(cve_stats)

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
    """Parse a subcommand (discover/communication) or the scan CLI."""
    arguments = list(sys.argv[1:] if argv is None else argv)
    subcommands = {
        "discover", "services", "http", "topology", "security", "plugins",
        "traffic", "vuln", "cve", "report", "profiles", "knowledge",
        "connect", "listen", "udp-connect", "udp-listen",
    }
    if arguments and arguments[0] in subcommands:
        return _parse_communication_args(arguments)
    if arguments and arguments[0] == "scan":
        return _parse_scan_args(arguments[1:])
    return _parse_scan_args(arguments)
