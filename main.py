"""Entry point for the network scanner."""

import logging
import sys

from CLI.banner import show_banner
from CLI.commands.communication import run_communication
from CLI.commands.discovery import run_discovery
from CLI.commands.http import run_http
from CLI.commands.knowledge import run_knowledge, update_knowledge
from CLI.commands.plugins import run_plugins
from CLI.commands.profiles import run_profiles
from CLI.commands.reports import run_report
from CLI.commands.scan import run_scan
from CLI.commands.security import run_security
from CLI.commands.services import run_services
from CLI.commands.topology import run_topology
from CLI.commands.traffic import run_traffic
from CLI.commands.vulnerability import run_cve, run_vuln
from CLI.parser import parse_args


logger = logging.getLogger(__name__)


def main() -> int:
    args = parse_args()
    logging.basicConfig(
        level=logging.INFO if getattr(args, "verbose", False) else logging.WARNING,
        format="%(levelname)s: %(message)s",
    )
    command = getattr(args, "command", None)
    # Structured output must keep stdout machine-readable, so the banner goes
    # to stderr whenever json/csv is requested (EVO-006).
    structured_output = getattr(args, "format", "text") != "text"
    show_banner(stream=sys.stderr if command or structured_output else None)
    if command == "discover":
        logger.info("starting host discovery for %s", args.target)
        return run_discovery(args)
    if command == "services":
        logger.info("identifying services on %s", args.target)
        return run_services(args)
    if command == "http":
        logger.info("observing HTTP/%s on %s", args.scheme, args.target)
        return run_http(args)
    if command == "topology":
        logger.info("building topology for %s", args.target)
        return run_topology(args)
    if command == "security":
        logger.info("running security assessment for %s", args.target)
        return run_security(args)
    if command == "plugins":
        logger.info("running plugins command: %s", getattr(args, "plugin_command", None))
        return run_plugins(args)
    if command == "traffic":
        logger.info("running traffic command: %s", getattr(args, "traffic_command", None))
        return run_traffic(args)
    if command == "vuln":
        logger.info("running vulnerability assessment for %s", args.target)
        return run_vuln(args)
    if command == "report":
        logger.info("generating report: %s", getattr(args, "report_command", None))
        return run_report(args)
    if command == "cve":
        logger.info("querying vulnerability intelligence: %s", getattr(args, "cve_command", None))
        return run_cve(args)
    if command == "profiles":
        logger.info("administering local profiles: %s", args.profile_action)
        return run_profiles(args)
    if command == "knowledge":
        logger.info("looking up local port knowledge")
        return run_knowledge(args)
    if command is not None:
        logger.info("starting network communication command %s", command)
        return run_communication(args)
    if args.update_knowledge:
        return update_knowledge()

    return run_scan(args)


if __name__ == "__main__":
    raise SystemExit(main())
