"""Geração de relatórios técnicos consolidados.

Consolida resultados de múltiplas execuções (scan, services, http, os-fingerprint,
topology, security, vuln, traffic) em um relatório técnico com estatísticas,
achados, vulnerabilidades e recomendações.
"""

from __future__ import annotations

import json
from typing import Literal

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
        status: Literal["completed", "failed", "interrupted"] = "completed",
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


def build_traffic_report(
    *,
    file_path: str,
    capture_format: str,
    summary: dict,
    flows: list[dict],
    findings: list[dict],
    timeline: list[dict],
    warnings: list[str] | tuple[str, ...] = (),
) -> dict:
    """Constroi relatorio estruturado de analise de trafego com rastreabilidade."""
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for finding in findings:
        sev = str(finding.get("severity", "info")).lower()
        if sev in severity_counts:
            severity_counts[sev] += 1
    return {
        "schema_version": "1.0",
        "report_type": "traffic_analysis",
        "generated_by": "network-scan traffic export",
        "file": file_path,
        "format": capture_format,
        "summary": summary,
        "severity_counts": severity_counts,
        "flows": flows,
        "findings": findings,
        "timeline": timeline,
        "warnings": list(warnings),
        "evidence_model": {
            "flow_traceability": "each flow includes packet_indexes referencing source capture packets",
            "finding_traceability": "each finding includes evidence fields such as flow/packet_index/txid when available",
            "timeline_traceability": "timeline buckets are derived from packet timestamps and protocol decoding",
        },
        "limitations": [
            "Passive/offline analysis only; no payload decryption or TLS key material handling.",
            "PCAPNG support is minimal (SHB/IDB/EPB/SPB).",
            "TCP reconstruction is flow-level and heuristic, not full stream reassembly.",
            "Anomaly findings are evidence-based indicators, not proof of malicious intent.",
        ],
    }


def generate_traffic_report(
    report: dict,
    output_format: Literal["text", "json", "csv"] = "text",
) -> str:
    """Renderiza relatorio de trafego em text/json/csv."""
    if output_format == "json":
        return json.dumps(report, ensure_ascii=False, indent=2)
    if output_format == "csv":
        lines = [
            "record_type,file,format,severity,category,title,flow,packet_index,detail"
        ]
        for finding in report.get("findings", []):
            evidence = finding.get("evidence", {}) or {}
            detail = str(finding.get("description", "")).replace(",", ";").replace("\n", " ")
            lines.append(
                ",".join([
                    "record:finding",
                    str(report.get("file", "")).replace(",", ";"),
                    str(report.get("format", "")),
                    str(finding.get("severity", "")),
                    str(finding.get("category", "")),
                    str(finding.get("title", "")).replace(",", ";"),
                    str(evidence.get("flow", "")).replace(",", ";"),
                    str(evidence.get("packet_index", "")),
                    detail,
                ])
            )
        for flow in report.get("flows", []):
            lines.append(
                ",".join([
                    "record:flow",
                    str(report.get("file", "")).replace(",", ";"),
                    str(report.get("format", "")),
                    "",
                    "flow",
                    str(flow.get("key", "")).replace(",", ";"),
                    str(flow.get("key", "")).replace(",", ";"),
                    "",
                    f"packets={flow.get('packet_count',0)} bytes={flow.get('bytes_total',0)} retrans={flow.get('retransmissions',0)} rst={flow.get('tcp_rst',0)}",
                ])
            )
        return "\n".join(lines)

    summary = report.get("summary", {})
    lines = [
        f"Relatorio de trafego: {report.get('file', '')}",
        f"Formato: {report.get('format', '')}",
        "",
        "Resumo:",
        f"  Pacotes: {summary.get('total_packets', 0)}",
        f"  Bytes: {summary.get('total_bytes', 0)}",
        f"  Fluxos: {len(report.get('flows', []))}",
        f"  Achados: {len(report.get('findings', []))}",
        f"  DNS consultas/respostas: {summary.get('dns_queries', 0)}/{summary.get('dns_responses', 0)}",
        f"  DNS sem resposta correlacionada: {summary.get('dns_unanswered', 0)}",
        f"  HTTP erros: {summary.get('http_error_responses', 0)}",
        "",
        "Achados:",
    ]
    findings = report.get("findings", [])
    if not findings:
        lines.append("  (nenhum indicador detectado pelos checks atuais)")
    for finding in findings:
        evidence = finding.get("evidence", {}) or {}
        lines.append(f"- [{str(finding.get('severity','')).upper()}] {finding.get('title','')}")
        lines.append(f"  evidencia: {evidence}")
    lines.append("")
    lines.append("Fluxos (rastreaveis):")
    for flow in report.get("flows", [])[:20]:
        lines.append(
            f"- {flow.get('key')} packets={flow.get('packet_count')} bytes={flow.get('bytes_total')} idx={flow.get('packet_indexes', [])[:10]}"
        )
    lines.append("")
    streams = report.get("streams", [])
    if streams:
        lines.append("Streams TCP (heuristicos, rastreaveis):")
        for stream in streams[:10]:
            key = stream.get('key')
            a = stream.get('directions', {}).get('a_to_b', {})
            b = stream.get('directions', {}).get('b_to_a', {})
            lines.append(f"- {key} a_to_b={a.get('payload_len',0)}B b_to_a={b.get('payload_len',0)}B packets={len(stream.get('packet_indexes',[]))}")
        lines.append("")
    lines.append("Limitacoes:")
    for item in report.get("limitations", []):
        lines.append(f"- {item}")
    return "\n".join(lines)
