"""Geração de relatórios técnicos consolidados.

Consolida resultados de múltiplas execuções (scan, services, http, os-fingerprint,
topology, security, vuln, traffic) em um relatório técnico com estatísticas,
achados, vulnerabilidades e recomendações.
"""

from __future__ import annotations

import json
from typing import Literal

from reporting.models import AssetRecord, ExecutionRecord, ObservationHistory
from reporting.inventory import AssetInventory


class TechnicalReport:
    """Relatório técnico consolidado de uma ou múltiplas execuções."""

    def __init__(
        self,
        report_id: str,
        title: str,
        generated_at: str | None = None,
    ) -> None:
        if not isinstance(report_id, str) or not report_id.strip():
            raise ValueError("report_id cannot be empty")
        if not isinstance(title, str) or not title.strip():
            raise ValueError("title cannot be empty")
        from datetime import datetime, timezone

        self.report_id = report_id
        self.title = title
        self.generated_at = generated_at or datetime.now(timezone.utc).isoformat()
        self.inventory = AssetInventory()
        self.severity_counts: dict[str, int] = {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "info": 0,
        }
        self.vuln_counts: dict[str, int] = {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "info": 0,
        }

    def add_execution(
        self,
        execution_id: str,
        command: str,
        target: str,
        hosts_scanned: int,
        ports_probed: int,
        findings_count: int,
        vulnerabilities_count: int,
        status: str = "completed",
        error_message: str | None = None,
    ) -> None:
        from datetime import datetime, timezone

        from reporting.models import ExecutionRecord

        self.inventory.add_execution(
            ExecutionRecord(
                execution_id=execution_id,
                started_at=datetime.now(timezone.utc).isoformat(),
                command=command,
                target=target,
                hosts_scanned=hosts_scanned,
                ports_probed=ports_probed,
                findings_count=findings_count,
                vulnerabilities_count=vulnerabilities_count,
                status=status,
                error_message=error_message,
            )
        )

    def add_asset(
        self,
        asset_id: str,
        address: str,
        hostname: str | None = None,
        os_family: str | None = None,
        os_name: str | None = None,
        os_confidence: float | None = None,
        services: tuple[str, ...] = (),
        open_ports: tuple[int, ...] = (),
    ) -> None:
        self.inventory.add_or_update_asset(
            asset_id=asset_id,
            address=address,
            hostname=hostname,
            os_family=os_family,
            os_name=os_name,
            os_confidence=os_confidence,
            services=services,
            open_ports=open_ports,
        )

    def add_finding(self, severity: str) -> None:
        if severity in self.severity_counts:
            self.severity_counts[severity] += 1

    def add_vulnerability(self, severity: str) -> None:
        if severity in self.vuln_counts:
            self.vuln_counts[severity] += 1

    def to_dict(self) -> dict:
        return {
            "report_id": self.report_id,
            "title": self.title,
            "generated_at": self.generated_at,
            "summary": {
                "assets": self.inventory.asset_count(),
                "executions": self.inventory.execution_count(),
                "findings_by_severity": dict(self.severity_counts),
                "vulnerabilities_by_severity": dict(self.vuln_counts),
            },
            "inventory": self.inventory.to_dict(),
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=2)

    def summary(self) -> str:
        lines = [
            f"Relatório Técnico: {self.title}",
            f"ID: {self.report_id}",
            f"Gerado em: {self.generated_at}",
            "",
            "Resumo:",
            f"  Ativos inventariados: {self.inventory.asset_count()}",
            f"  Execuções: {self.inventory.execution_count()}",
            "",
            "Achados por severidade:",
        ]
        for sev in ("critical", "high", "medium", "low", "info"):
            count = self.severity_counts[sev]
            if count > 0:
                lines.append(f"  {sev}: {count}")
        lines.append("")
        lines.append("Vulnerabilidades por severidade:")
        for sev in ("critical", "high", "medium", "low", "info"):
            count = self.vuln_counts[sev]
            if count > 0:
                lines.append(f"  {sev}: {count}")
        lines.append("")
        lines.append("Ativos:")
        for asset in self.inventory.assets():
            ports = ",".join(str(p) for p in sorted(asset.open_ports))
            lines.append(
                f"  {asset.address} (portas: {ports or '-'}, "
                f"obs: {asset.observation_count})"
            )
        return "\n".join(lines)


def generate_report(
    report: TechnicalReport,
    output_format: Literal["text", "json", "csv"] = "text",
) -> str:
    """Gera um relatório técnico no formato especificado."""
    if output_format == "json":
        return report.to_json()
    if output_format == "csv":
        lines = [
            "report_id,title,generated_at,assets,executions,"
            "findings_critical,findings_high,findings_medium,findings_low,findings_info,"
            "vulns_critical,vulns_high,vulns_medium,vulns_low,vulns_info"
        ]
        s = report.severity_counts
        v = report.vuln_counts
        lines.append(
            ",".join(
                [
                    report.report_id,
                    report.title.replace(",", ";"),
                    report.generated_at,
                    str(report.inventory.asset_count()),
                    str(report.inventory.execution_count()),
                    str(s["critical"]),
                    str(s["high"]),
                    str(s["medium"]),
                    str(s["low"]),
                    str(s["info"]),
                    str(v["critical"]),
                    str(v["high"]),
                    str(v["medium"]),
                    str(v["low"]),
                    str(v["info"]),
                ]
            )
        )
        return "\n".join(lines)
    return report.summary()
