"""Verificações de vulnerabilidade baseadas em evidências observadas.

Este módulo implementa verificações passivas de vulnerabilidade que analisam
resultados já coletados (scan, services, http, os-fingerprint) e produzem
vulnerabilidades (Vulnerability) com evidência, severidade e confiança.
Nenhuma verificação executa exploração ou validação ativa de exploração.
"""

from __future__ import annotations

from typing import Literal

from discovery.result import ScanResult
from fingerprint.service import ServiceIdentification
from fingerprint.http import HttpObservation
from fingerprint.OS import OSFingerprint
from vuln.vulnerability import (
    Vulnerability,
    VulnSeverity,
    VulnConfidence,
)

# Portas comumente usadas para interfaces de administração.
_ADMIN_PORTS: dict[int, str] = {
    8080: "HTTP alternativo (administração)",
    8443: "HTTPS alternativo (administração)",
    10000: "Webmin",
    5900: "VNC",
    5901: "VNC",
    3389: "RDP",
    5984: "CouchDB",
    27017: "MongoDB",
    6379: "Redis",
    11211: "Memcached",
    9200: "Elasticsearch",
    9300: "Elasticsearch",
    5601: "Kibana",
}

# Versões de OpenSSH com vulnerabilidades conhecidas (exemplos ilustrativos).
_OLD_OPENSSH_VERSIONS: dict[str, str] = {
    "SSH-2.0-OpenSSH_4.": "Versão antiga com múltiplas vulnerabilidades conhecidas",
    "SSH-2.0-OpenSSH_5.": "Versão antiga com vulnerabilidades conhecidas",
    "SSH-2.0-OpenSSH_6.": "Versão antiga com vulnerabilidades conhecidas",
    "SSH-2.0-OpenSSH_7.": "Versão antiga com vulnerabilidades conhecidas",
}

# Versões de TLS/SSL consideradas obsoletas e inseguras.
_OBSOLETE_TLS_VERSIONS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}


def _make_vuln(
    vuln_id: str,
    cve_id: str | None,
    target: str,
    port: int | None,
    protocol: str | None,
    title: str,
    description: str,
    severity: VulnSeverity,
    confidence: VulnConfidence,
    evidence: str,
    recommendation: str,
    references: tuple[str, ...] = (),
) -> Vulnerability:
    return Vulnerability(
        vuln_id=vuln_id,
        cve_id=cve_id,
        target=target,
        port=port,
        protocol=protocol,
        title=title,
        description=description,
        severity=severity,
        confidence=confidence,
        evidence=evidence,
        recommendation=recommendation,
        references=references,
    )


def check_outdated_ssh(
    target: str,
    port: int,
    service: str | None,
    evidence_items: tuple[tuple[str, str], ...],
) -> Vulnerability | None:
    """Flag versão antiga do OpenSSH baseada em banner."""
    if service != "ssh":
        return None
    for method, observation in evidence_items:
        if method != "banner":
            continue
        for prefix, desc in _OLD_OPENSSH_VERSIONS.items():
            if observation.startswith(prefix):
                return _make_vuln(
                    vuln_id=f"VULN-OLD-SSH-{target}:{port}",
                    cve_id=None,
                    target=target,
                    port=port,
                    protocol="tcp",
                    title=f"OpenSSH desatualizado na porta {port}",
                    description=(
                        f"O banner SSH na porta {port} indica uma versão antiga "
                        f"({desc.lower()}). Versões antigas podem conter "
                        "vulnerabilidades conhecidas. O banner pode ser forçado."
                    ),
                    severity="medium",
                    confidence="possible",
                    evidence=f"Banner SSH: {observation[:200]}",
                    recommendation=(
                        "Atualize o OpenSSH para uma versão suportada. Verifique "
                        "independentemente a versão instalada no servidor."
                    ),
                    references=(
                        "https://www.openssh.com/",
                    ),
                )
    return None


def check_obsolete_tls(
    target: str,
    port: int,
    observation: HttpObservation,
) -> Vulnerability | None:
    """Flag uso de versão TLS obsoleta (SSLv2, SSLv3, TLS 1.0, TLS 1.1)."""
    if observation.scheme != "https":
        return None
    if observation.state != "observed":
        return None
    if observation.tls is None:
        return None
    tls_version = observation.tls.version
    if tls_version in _OBSOLETE_TLS_VERSIONS:
        return _make_vuln(
            vuln_id=f"VULN-OBSOLETE-TLS-{target}:{port}",
            cve_id=None,
            target=target,
            port=port,
            protocol="tcp",
            title=f"Versão TLS obsoleta ({tls_version}) na porta {port}",
            description=(
                f"O servidor na porta {port} usa {tls_version}, que é considerada "
                "obsoleta e insegura. Pode ser vulnerável a ataques como POODLE, "
                "BEAST ou downgrade de protocolo."
            ),
            severity="high" if tls_version in {"SSLv2", "SSLv3"} else "medium",
            confidence="confirmed",
            evidence=f"TLS {tls_version} observado na porta {port}",
            recommendation=(
                "Desabilite versões obsoletas de TLS no servidor. Configure "
                "apenas TLS 1.2 ou superior."
            ),
            references=(
                "https://www.openssl.org/",
                "https://tools.ietf.org/html/rfc8996",
            ),
        )
    return None


def check_admin_interface_exposed(
    target: str,
    port: int,
    protocol: str,
    state: str,
    service: str | None,
) -> Vulnerability | None:
    """Flag porta de administração exposta."""
    if state != "open":
        return None
    if port not in _ADMIN_PORTS:
        return None
    svc_name = _ADMIN_PORTS[port]
    return _make_vuln(
        vuln_id=f"VULN-ADMIN-EXPOSED-{target}:{port}",
        cve_id=None,
        target=target,
        port=port,
        protocol=protocol,
        title=f"Interface de administração exposta: {svc_name}",
        description=(
            f"A porta {port} ({svc_name}) está aberta e pode expor uma interface "
            "de administração. Interfaces de administração expostas na rede são "
            "alvos comuns de ataques de força bruta e exploração de "
            "vulnerabilidades."
        ),
        severity="medium",
        confidence="possible",
        evidence=f"Porta {port}/{protocol} aberta ({svc_name})",
        recommendation=(
            "Restrinja o acesso à interface de administração por firewall ou "
            "VPN. Use autenticação forte e considere desabilitar o acesso "
            "remoto se não for necessário."
        ),
        references=(),
    )


def check_https_no_cert_validation(
    target: str,
    port: int,
    observation: HttpObservation,
) -> Vulnerability | None:
    """Flag HTTPS sem validação de certificado."""
    if observation.scheme != "https":
        return None
    if observation.state != "observed":
        return None
    return _make_vuln(
        vuln_id=f"VULN-HTTPS-NO-CERT-{target}:{port}",
        cve_id=None,
        target=target,
        port=port,
        protocol="tcp",
        title="HTTPS sem validação de certificado",
        description=(
            f"A resposta HTTPS na porta {port} foi observada, mas o scanner não "
            "valida a cadeia de certificados TLS por design. Não é possível "
            "confirmar a identidade do servidor."
        ),
        severity="low",
        confidence="confirmed",
        evidence=(
            f"HTTP/{port}: {observation.status_code or 'observed'} — "
            "cadeia de certificados não validada"
        ),
        recommendation=(
            "Valide independentemente o certificado TLS do servidor antes de "
            "confiar na identidade do servidor."
        ),
        references=(),
    )


def check_service_version_disclosure(
    target: str,
    port: int,
    service: str | None,
    evidence_items: tuple[tuple[str, str], ...],
) -> Vulnerability | None:
    """Flag divulgação de versão de serviço em banner."""
    if service is None:
        return None
    for method, observation in evidence_items:
        if method != "banner":
            continue
        # Verifica se o banner contém número de versão (padrão simples: X.Y ou X.Y.Z)
        import re

        version_match = re.search(r"\d+\.\d+(?:\.\d+)?", observation)
        if version_match:
            version = version_match.group(0)
            return _make_vuln(
                vuln_id=f"VULN-VERSION-DISCLOSE-{target}:{port}",
                cve_id=None,
                target=target,
                port=port,
                protocol="tcp",
                title=f"Divulgação de versão do serviço: {service} {version}",
                description=(
                    f"O banner do serviço {service} na porta {port} revela a "
                    f"versão {version}. Isso pode auxiliar atacantes na "
                    "identificação de vulnerabilidades específicas da versão."
                ),
                severity="low",
                confidence="possible",
                evidence=f"Banner: {observation[:200]}",
                recommendation=(
                    "Considere ocultar ou personalizar banners de serviço para "
                    "não revelar versões específicas."
                ),
                references=(),
            )
    return None


def assess_vulnerabilities(
    target: str,
    scan_results: list[tuple[str, int, ScanResult]],
    service_results: list[tuple[str, int, ServiceIdentification]],
    http_results: list[tuple[str, int, HttpObservation]],
    os_results: list[tuple[str, OSFingerprint]],
) -> list[Vulnerability]:
    """Executa todas as verificações de vulnerabilidade sobre os resultados.

    Retorna a lista de vulnerabilidades, ordenada por severidade
    (critical → info).
    """
    vulns: list[Vulnerability] = []

    # Índice de serviços por (target, port).
    services_by_target_port: dict[tuple[str, int], ServiceIdentification] = {}
    for address, port, identification in service_results:
        services_by_target_port[(address, port)] = identification

    # Índice de HTTP por (target, port).
    http_by_target_port: dict[tuple[str, int], HttpObservation] = {}
    for address, port, observation in http_results:
        http_by_target_port[(address, port)] = observation

    # Índice de OS por target.
    os_by_target: dict[str, OSFingerprint] = {}
    for address, fingerprint in os_results:
        os_by_target[address] = fingerprint

    for address, port, result in scan_results:
        protocol = result.protocol
        state = result.state

        # Identificação de serviço para esta porta.
        identification = services_by_target_port.get((address, port))
        service_name = identification.service if identification else None
        evidence_items = tuple(
            (item.method, item.observation) for item in (identification.evidence or ())
        ) if identification else ()

        # Verificação 1: OpenSSH desatualizado.
        vuln = check_outdated_ssh(
            target=address,
            port=port,
            service=service_name,
            evidence_items=evidence_items,
        )
        if vuln:
            vulns.append(vuln)

        # Verificação 2: Interface de administração exposta.
        vuln = check_admin_interface_exposed(
            target=address,
            port=port,
            protocol=protocol,
            state=state,
            service=service_name,
        )
        if vuln:
            vulns.append(vuln)

        # Verificação 3: Divulgação de versão de serviço.
        vuln = check_service_version_disclosure(
            target=address,
            port=port,
            service=service_name,
            evidence_items=evidence_items,
        )
        if vuln:
            vulns.append(vuln)

    # Verificação 4: TLS obsoleto.
    for address, port, observation in http_results:
        vuln = check_obsolete_tls(
            target=address,
            port=port,
            observation=observation,
        )
        if vuln:
            vulns.append(vuln)

        # Verificação 5: HTTPS sem validação de certificado.
        vuln = check_https_no_cert_validation(
            target=address,
            port=port,
            observation=observation,
        )
        if vuln:
            vulns.append(vuln)

    # Ordenar por severidade.
    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    vulns.sort(key=lambda v: severity_order.get(v.severity, 99))
    return vulns
