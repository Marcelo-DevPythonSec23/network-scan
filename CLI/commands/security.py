"""Handler do comando ``security`` (EVO-015 Etapa I)."""

from __future__ import annotations

from fingerprint.service import ServiceIdentification
from fingerprint.http import HttpObservation
from CLI.engine import FILE_DESCRIPTOR_ERROR
from assessment.finding import Finding
from knowledge.database import KnowledgeDatabase
from knowledge.repository import PortRepository
from discovery.result import ScanResult
import argparse
from fingerprint.os_fingerprint import assess_os
from assessment.security import assess_security
import errno
from fingerprint.service import identify_service
import json
from fingerprint.http import observe_http
from discovery.dns import resolve_ipv4
from CLI.engine import run_ordered_jobs
from discovery.tcp import scan_port
import socket
import sqlite3
import sys




def _print_security_summary(findings: list[Finding]) -> None:
    counts: dict[str, int] = {}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    parts = [f"{severity}: {count}" for severity, count in sorted(counts.items())]
    print(
        f"Security findings: {len(findings)} total (" + ", ".join(parts) + ")",
        file=sys.stderr,
    )




def run_security(args: argparse.Namespace) -> int:
    """Run passive security assessment checks on scan results."""
    try:
        addresses = resolve_ipv4(args.target)
    except (socket.gaierror, OSError) as exc:
        print(f"error: could not resolve {args.target}: {exc}", file=sys.stderr)
        return 2

    if not addresses:
        print(f"error: no IPv4 addresses for {args.target}", file=sys.stderr)
        return 2

    # Portas a usar: explicitas ou do perfil default.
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
        print("error: no ports to assess for security", file=sys.stderr)
        return 2

    worker_failed = False
    scan_results: list[tuple[str, int, ScanResult]] = []
    service_results: list[tuple[str, int, ServiceIdentification]] = []
    http_results: list[tuple[str, int, HttpObservation]] = []

    # --- Varredura de portas ------------------------------------------
    try:
        for address in addresses:
            for port in ports:
                try:
                    result = scan_port(address, port, args.timeout)
                    scan_results.append((address, port, result))
                except OSError as exc:
                    if exc.errno in {errno.EMFILE, errno.ENFILE}:
                        print(FILE_DESCRIPTOR_ERROR, file=sys.stderr)
                        _print_security_summary([])
                        return 1
                    worker_failed = True
    except OSError as exc:
        if exc.errno not in {errno.EMFILE, errno.ENFILE}:
            raise
        print(FILE_DESCRIPTOR_ERROR, file=sys.stderr)
        return 1

    # --- Identificação de serviços ------------------------------------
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
                address, port = job
                if isinstance(outcome, Exception):
                    if isinstance(outcome, OSError) and outcome.errno in {
                        errno.EMFILE,
                        errno.ENFILE,
                    }:
                        print(FILE_DESCRIPTOR_ERROR, file=sys.stderr)
                        _print_security_summary([])
                        return 1
                    worker_failed = True
                    continue
                service_results.append((address, port, outcome))
        except OSError as exc:
            if exc.errno not in {errno.EMFILE, errno.ENFILE}:
                raise
            print(FILE_DESCRIPTOR_ERROR, file=sys.stderr)
            return 1

    # --- Observação HTTP (opcional) -----------------------------------
    if args.include_http:
        http_ports = [80, 443]
        http_jobs = [(address, port) for address in addresses for port in http_ports]
        try:
            for http_job, http_outcome in run_ordered_jobs(
                lambda item: observe_http(
                    item[0],
                    item[1],
                    tls=(item[1] == 443),
                    path="/",
                    timeout=args.timeout,
                ),
                http_jobs,
                args.concurrency,
            ):
                address, port = http_job
                if isinstance(http_outcome, Exception):
                    if isinstance(http_outcome, OSError) and http_outcome.errno in {
                        errno.EMFILE,
                        errno.ENFILE,
                    }:
                        print(FILE_DESCRIPTOR_ERROR, file=sys.stderr)
                        _print_security_summary([])
                        return 1
                    worker_failed = True
                    continue
                http_results.append((address, port, http_outcome))
        except OSError as exc:
            if exc.errno not in {errno.EMFILE, errno.ENFILE}:
                raise
            print(FILE_DESCRIPTOR_ERROR, file=sys.stderr)
            return 1

    # --- Fingerprint de SO (opcional) ---------------------------------
    # (coletado mas não usado diretamente nas verificações atuais;
    #  disponível para futuras verificações de segurança baseadas em SO)
    if args.include_os_fingerprint:
        os_port = ports[0] if ports else 80
        for address in addresses:
            try:
                assess_os(address, os_port, args.timeout)
            except OSError as exc:
                if exc.errno in {errno.EMFILE, errno.ENFILE}:
                    print(FILE_DESCRIPTOR_ERROR, file=sys.stderr)
                    _print_security_summary([])
                    return 1
                worker_failed = True

    # --- Avaliação de segurança ---------------------------------------
    # Usa o primeiro endereço como target para os achados (ou cada um individualmente).
    findings: list[Finding] = []
    for address in addresses:
        addr_scan = [(a, p, r) for a, p, r in scan_results if a == address]
        addr_service = [(a, p, s) for a, p, s in service_results if a == address]
        addr_http = [(a, p, h) for a, p, h in http_results if a == address]
        findings.extend(
            assess_security(address, addr_scan, addr_service, addr_http)
        )

    # --- Saída --------------------------------------------------------
    output_format = getattr(args, "format", "text")
    if output_format == "json":
        print(_findings_to_json(findings))
    elif output_format == "csv":
        print(_findings_to_csv(findings))
    else:
        for finding in findings:
            severity_tag = finding.severity.upper()
            port_str = f":{finding.port}" if finding.port is not None else ""
            print(
                f"[{severity_tag}] {finding.check_id} ({finding.target}{port_str}): "
                f"{finding.title}"
            )
            if getattr(args, "verbose", False) or finding.severity in {
                "high",
                "critical",
                "medium",
            }:
                print(f"    {finding.description}")
                print(f"    Evidence: {finding.evidence}")
                print(f"    Recommendation: {finding.recommendation}")
                if finding.limitations:
                    print(f"    Limitations: {'; '.join(finding.limitations)}")
                print()

    _print_security_summary(findings)
    return 1 if worker_failed else 0




def _findings_to_json(findings: list[Finding]) -> str:

    data = [
        {
            "finding_id": f.finding_id,
            "target": f.target,
            "port": f.port,
            "protocol": f.protocol,
            "check_id": f.check_id,
            "title": f.title,
            "description": f.description,
            "severity": f.severity,
            "confidence": f.confidence,
            "evidence": f.evidence,
            "recommendation": f.recommendation,
            "timestamp": f.timestamp,
            "limitations": list(f.limitations),
        }
        for f in findings
    ]
    return json.dumps(data, ensure_ascii=False, indent=2)




def _findings_to_csv(findings: list[Finding]) -> str:
    lines = [
        "finding_id,target,port,protocol,check_id,title,description,"
        "severity,confidence,evidence,recommendation,timestamp,limitations"
    ]
    for f in findings:
        lines.append(
            ",".join(
                [
                    f.finding_id,
                    f.target,
                    str(f.port) if f.port is not None else "",
                    f.protocol or "",
                    f.check_id,
                    f.title.replace(",", ";"),
                    f.description.replace(",", ";"),
                    f.severity,
                    f.confidence,
                    f.evidence.replace(",", ";"),
                    f.recommendation.replace(",", ";"),
                    f.timestamp,
                    ";".join(f.limitations),
                ]
            )
        )
    return "\n".join(lines)
