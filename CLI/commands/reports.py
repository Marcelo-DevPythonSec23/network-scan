"""Handler do comando ``report`` (EVO-015 Etapa I)."""

from __future__ import annotations

from reporting.inventory import AssetInventory
from CLI.engine import FILE_DESCRIPTOR_ERROR
from knowledge.database import KnowledgeDatabase
from knowledge.repository import PortRepository
from reporting.report import TechnicalReport
import argparse
from vuln.checks import assess_vulnerabilities
import errno
from reporting.inventory import generate_inventory_report
from reporting.report import generate_report
from fingerprint.service import identify_service
from fingerprint.http import observe_http
from discovery.dns import resolve_ipv4
from CLI.engine import run_ordered_jobs
from discovery.tcp import scan_port
import socket
import sqlite3
import sys




def run_report(args: argparse.Namespace) -> int:
    """Generate technical reports and asset inventory."""
    subcommand = getattr(args, "report_command", None)
    output_format = getattr(args, "format", "text")

    if subcommand == "inventory":
        inventory = AssetInventory()
        target = getattr(args, "target", None)
        ports = args.ports
        if ports is None:
            try:
                with KnowledgeDatabase() as database:
                    repository = PortRepository(database)
                    profiles = repository.get_profiles()
                    if "default" not in profiles:
                        print(
                            "error: default profile not available in local knowledge",
                            file=sys.stderr,
                        )
                        return 2
                    ports = tuple(repository.get_ports("default", "tcp"))
            except (OSError, sqlite3.Error, ValueError) as exc:
                print(f"error: could not read local port knowledge: {exc}", file=sys.stderr)
                return 2

        if not ports:
            print("error: no ports for inventory", file=sys.stderr)
            return 2

        try:
            addresses = resolve_ipv4(target) if target else ("127.0.0.1",)
        except (socket.gaierror, OSError) as exc:
            print(f"error: could not resolve {target}: {exc}", file=sys.stderr)
            return 2

        for address in addresses:
            for port in ports:
                try:
                    result = scan_port(address, port, args.timeout)
                    if result.state == "open":
                        inventory.add_or_update_asset(
                            asset_id=f"host:{address}",
                            address=address,
                            services=(f"{result.protocol}/{result.port}",),
                            open_ports=(port,),
                        )
                except OSError as exc:
                    if exc.errno in {errno.EMFILE, errno.ENFILE}:
                        print(FILE_DESCRIPTOR_ERROR, file=sys.stderr)
                        return 1

        if output_format == "json":
            print(inventory.to_json())
        elif output_format == "csv":
            print(generate_inventory_report(inventory, "csv"))
        else:
            print(inventory.summary())
        return 0

    if subcommand == "generate":
        report_id = getattr(args, "report_id", "report-1")
        title = getattr(args, "title", "Network Scanner Technical Report")
        target = getattr(args, "target", None)
        ports = args.ports
        if ports is None:
            try:
                with KnowledgeDatabase() as database:
                    repository = PortRepository(database)
                    profiles = repository.get_profiles()
                    if "default" not in profiles:
                        print(
                            "error: default profile not available in local knowledge",
                            file=sys.stderr,
                        )
                        return 2
                    ports = tuple(repository.get_ports("default", "tcp"))
            except (OSError, sqlite3.Error, ValueError) as exc:
                print(f"error: could not read local port knowledge: {exc}", file=sys.stderr)
                return 2

        if not ports:
            print("error: no ports for report", file=sys.stderr)
            return 2

        try:
            addresses = resolve_ipv4(target) if target else ("127.0.0.1",)
        except (socket.gaierror, OSError) as exc:
            print(f"error: could not resolve {target}: {exc}", file=sys.stderr)
            return 2

        report = TechnicalReport(report_id=report_id, title=title)
        worker_failed = False

        # Scan
        scan_results = []
        for address in addresses:
            for port in ports:
                try:
                    result = scan_port(address, port, args.timeout)
                    scan_results.append((address, port, result))
                    if result.state == "open":
                        report.add_asset(
                            asset_id=f"host:{address}",
                            address=address,
                            open_ports=(port,),
                        )
                except OSError as exc:
                    if exc.errno in {errno.EMFILE, errno.ENFILE}:
                        print(FILE_DESCRIPTOR_ERROR, file=sys.stderr)
                        return 1
                    worker_failed = True

        report.add_execution(
            execution_id=f"{report_id}-scan",
            command="scan",
            target=target or ",".join(addresses),
            hosts_scanned=len(addresses),
            ports_probed=len(ports),
            findings_count=len(scan_results),
            vulnerabilities_count=0,
        )

        # Security (opcional)
        if getattr(args, "include_security", False):
            service_results = []
            open_ports = [
                (address, port) for address, port, result in scan_results
                if result.state == "open"
            ]
            if open_ports:
                try:
                    for job, outcome in run_ordered_jobs(
                        lambda item: identify_service(item[0], item[1], args.timeout),
                        open_ports,
                        args.concurrency,
                    ):
                        addr, port = job
                        if isinstance(outcome, Exception):
                            if isinstance(outcome, OSError) and outcome.errno in {
                                errno.EMFILE, errno.ENFILE,
                            }:
                                print(FILE_DESCRIPTOR_ERROR, file=sys.stderr)
                                return 1
                            worker_failed = True
                            continue
                        service_results.append((addr, port, outcome))
                except OSError as exc:
                    if exc.errno not in {errno.EMFILE, errno.ENFILE}:
                        raise
                    print(FILE_DESCRIPTOR_ERROR, file=sys.stderr)
                    return 1

            # Vulnerability (opcional)
            if getattr(args, "include_vuln", False):
                vulns = assess_vulnerabilities(
                    target or addresses[0] if addresses else "127.0.0.1",
                    scan_results,
                    service_results,
                    [],
                    [],
                )
                for v in vulns:
                    report.add_vulnerability(v.severity)

        # HTTP (opcional)
        if getattr(args, "include_http", False):
            http_ports = [80, 443]
            http_jobs = [(address, port) for address in addresses for port in http_ports]
            try:
                for http_job, http_outcome in run_ordered_jobs(
                    lambda item: observe_http(
                        item[0], item[1], tls=(item[1] == 443), path="/",
                        timeout=args.timeout,
                    ),
                    http_jobs,
                    args.concurrency,
                ):
                    addr, port = http_job
                    if isinstance(http_outcome, Exception):
                        if isinstance(http_outcome, OSError) and http_outcome.errno in {
                            errno.EMFILE, errno.ENFILE,
                        }:
                            print(FILE_DESCRIPTOR_ERROR, file=sys.stderr)
                            return 1
                        worker_failed = True
                        continue
                # HTTP não adiciona ao relatório diretamente, apenas conta
                report.add_execution(
                    execution_id=f"{report_id}-http",
                    command="http",
                    target=target or ",".join(addresses),
                    hosts_scanned=len(addresses),
                    ports_probed=len(http_ports),
                    findings_count=len(http_jobs),
                    vulnerabilities_count=0,
                )
            except OSError as exc:
                if exc.errno not in {errno.EMFILE, errno.ENFILE}:
                    raise
                print(FILE_DESCRIPTOR_ERROR, file=sys.stderr)
                return 1

        if output_format == "json":
            print(report.to_json())
        elif output_format == "csv":
            print(generate_report(report, "csv"))
        else:
            print(report.summary())

        return 1 if worker_failed else 0

    # No subcommand specified: show help.
    print(
        "error: report subcommand required (generate, inventory)", file=sys.stderr
    )
    return 2
