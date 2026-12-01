"""Verificações de segurança baseadas em evidências observadas.

Este módulo implementa verificações passivas de segurança que analisam
resultados já coletados (scan, services, http, os-fingerprint) e produzem
achados (Finding) com evidência, severidade e confiança. Nenhuma verificação
executa exploração, autenticação ou alteração de estado do alvo.
"""

from __future__ import annotations

from typing import Literal

from discovery.result import ScanResult
from fingerprint.service import ServiceIdentification
from fingerprint.http import HttpObservation
from assessment.finding import Finding, FindingSeverity, FindingConfidence

# Portas associadas a protocolos inseguros sem criptografia nativa.
_UNENCRYPTED_PORTS: dict[int, str] = {
    21: "FTP",
    23: "Telnet",
    25: "SMTP",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
}

# Serviços esperados em portas padrão da IANA (apenas referência, não prova).
_STANDARD_PORTS: dict[int, str] = {
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3389: "RDP",
}

# Versões de OpenSSH consideradas antigas (exemplo ilustrativo; não exaustivo).
_OLD_OPENSSH_PREFIXES = ("SSH-2.0-OpenSSH_1.", "SSH-2.0-OpenSSH_2.", "SSH-2.0-OpenSSH_3.", "SSH-2.0-OpenSSH_4.")


def _make_finding(
    finding_id: str,
    target: str,
    port: int | None,
    protocol: str | None,
    check_id: str,
    title: str,
    description: str,
    severity: FindingSeverity,
    confidence: FindingConfidence,
    evidence: str,
    recommendation: str,
    limitations: tuple[str, ...] = (),
) -> Finding:
    return Finding(
        finding_id=finding_id,
        target=target,
        port=port,
        protocol=protocol,
        check_id=check_id,
        title=title,
        description=description,
        severity=severity,
        confidence=confidence,
        evidence=evidence,
        recommendation=recommendation,
        limitations=limitations,
    )


def check_unencrypted_protocol(
    target: str,
    port: int,
    protocol: str,
    state: str,
    service: str | None,
) -> Finding | None:
    """Flag porta aberta com protocolo inseguro sem criptografia.

    Apenas observa o estado da porta e o serviço identificado; não testa
    se a criptografia está ativa (isso exigiria probes adicionais).
    """
    if state != "open":
        return None
    if port not in _UNENCRYPTED_PORTS:
        return None
    proto_name = _UNENCRYPTED_PORTS[port]
    evidence = f"Porta {port}/{protocol} aberta com serviço {proto_name}"
    if service:
        evidence += f" (identificado: {service})"
    return _make_finding(
        finding_id=f"SEC-UNENCRYPTED-{target}:{port}",
        target=target,
        port=port,
        protocol=protocol,
        check_id="unencrypted-protocol",
        title=f"Protocolo sem criptografia exposto: {proto_name}",
        description=(
            f"O protocolo {proto_name} está exposto na porta {port} sem "
            "evidência de criptografia de trânsito. Credenciais e dados podem "
            "ser transmitidos em texto claro."
        ),
        severity="medium",
        confidence="possible",
        evidence=evidence,
        recommendation=(
            f"Desative {proto_name} ou migre para uma alternativa criptografada "
            "(ex.: SFTP em vez de FTP, SSH em vez de Telnet, IMAPS/POP3S em vez "
            "de IMAP/POP3)."
        ),
        limitations=(
            "Não verifica se a criptografia é negociada após o banner inicial.",
        ),
    )


def check_service_on_non_standard_port(
    target: str,
    port: int,
    protocol: str,
    service: str | None,
) -> Finding | None:
    """Flag serviço conhecido executado em porta não padrão da IANA.

    A porta não padrão não é, por si só, uma vulnerabilidade; pode ser uma
    escolha legítima de configuração. O achado é informativo.
    """
    if service is None:
        return None
    service_upper = service.upper()
    for standard_port, expected_service in _STANDARD_PORTS.items():
        if expected_service.upper() == service_upper and port != standard_port:
            return _make_finding(
                finding_id=f"SEC-NONSTANDARD-PORT-{target}:{port}",
                target=target,
                port=port,
                protocol=protocol,
                check_id="non-standard-port",
                title=f"Serviço {service} em porta não padrão ({port})",
                description=(
                    f"O serviço {service} (padrão IANA: porta {standard_port}) "
                    f"está ouvindo na porta {port}. Isso não indica vulnerabilidade "
                    "por si só, mas pode mascarar o serviço de inventários e "
                    "controles de firewall baseados em porta."
                ),
                severity="info",
                confidence="confirmed",
                evidence=(
                    f"Serviço {service} identificado na porta {port}/{protocol}; "
                    f"porta padrão esperada: {standard_port}"
                ),
                recommendation=(
                    "Confirme se a porta não padrão é intencional. Documente a "
                    "configuração e certifique-se de que controles de firewall e "
                    "monitoramento estejam cientes da porta alternativa."
                ),
                limitations=(
                    "A identificação do serviço se baseia em banner; a porta não "
                    "padrão pode ser uma escolha legítima de arquitetura."
                ),
            )
    return None


def check_unidentified_open_port(
    target: str,
    port: int,
    protocol: str,
    state: str,
    service: str | None,
) -> Finding | None:
    """Flag porta aberta sem serviço identificado.

    Uma porta aberta sem banner reconhecido pode ser um serviço personalizado,
    um protocolo não catalogueado ou uma porta de administração exposta.
    """
    if state != "open":
        return None
    if service is not None:
        return None
    return _make_finding(
        finding_id=f"SEC-UNIDENTIFIED-{target}:{port}",
        target=target,
        port=port,
        protocol=protocol,
        check_id="unidentified-open-port",
        title=f"Porta aberta sem serviço identificado: {port}",
        description=(
            f"A porta {port}/{protocol} está aberta, mas nenhum serviço foi "
            "identificado a partir do banner. Pode ser um serviço personalizado, "
            "um protocolo não catalogueado ou uma interface de administração."
        ),
        severity="low",
        confidence="possible",
        evidence=f"Porta {port}/{protocol} aberta; nenhum banner de serviço reconhecido.",
        recommendation=(
            "Investigue o serviço na porta {port}. Determine se é necessário, "
            "se deve ser restrito por firewall e se possui controles de "
            "autenticação adequados."
        ).format(port=port),
        limitations=(
            "A ausência de banner não prova que a porta esteja inativa nem que "
            "haja um serviço vulnerável."
        ),
    )


def check_https_without_validation(
    target: str,
    port: int,
    observation: HttpObservation,
) -> Finding | None:
    """Flag resposta HTTPS sem validação de cadeia de certificados.

    O scanner não valida certificados TLS por design. Este achado lembra o
    operador de que a observação HTTPS não garante autenticidade do servidor.
    """
    if observation.scheme != "https":
        return None
    if observation.state != "observed":
        return None
    return _make_finding(
        finding_id=f"SEC-HTTPS-NOT-VALIDATED-{target}:{port}",
        target=target,
        port=port,
        protocol="tcp",
        check_id="https-cert-not-validated",
        title="HTTPS observado sem validação de certificado",
        description=(
            f"A resposta HTTPS na porta {port} foi observada, mas o scanner não "
            "valida a cadeia de certificados TLS por design. A identidade do "
            "servidor não foi confirmada."
        ),
        severity="low",
        confidence="confirmed",
        evidence=(
            f"HTTP/{port}: {observation.status_code or 'observed'} — TLS "
            f"{observation.tls.version if observation.tls else 'desconhecido'}; "
            "cadeia de certificados não validada"
        ),
        recommendation=(
            "Valide independentemente o certificado TLS do servidor (ex.: "
            "inspecionar o certificado no navegador ou com openssl s_client) "
            "antes de confiar na identidade do servidor."
        ),
        limitations=(
            "O scanner não valida cadeias de certificados TLS por design; este "
            "achado é um lembrete, não uma detecção de certificado inválido."
        ),
    )


def check_old_ssh_version(
    target: str,
    port: int,
    service: str | None,
    evidence_items: tuple[tuple[str, str], ...],
) -> Finding | None:
    """Flag versão antiga do OpenSSH baseada em banner.

    A versão do banner pode ser forçada; o achado é classificado como possível.
    """
    if service != "ssh":
        return None
    for method, observation in evidence_items:
        if method != "banner":
            continue
        for prefix in _OLD_OPENSSH_PREFIXES:
            if observation.startswith(prefix):
                return _make_finding(
                    finding_id=f"SEC-OLD-SSH-{target}:{port}",
                    target=target,
                    port=port,
                    protocol="tcp",
                    check_id="old-ssh-version",
                    title=f"Versão antiga do OpenSSH na porta {port}",
                    description=(
                        f"O banner SSH na porta {port} indica uma versão antiga "
                        "do OpenSSH, que pode conter vulnerabilidades conhecidas. "
                        "O banner pode ser forçado, então este é um indício, não "
                        "uma confirmação."
                    ),
                    severity="medium",
                    confidence="possible",
                    evidence=f"Banner SSH: {observation[:200]}",
                    recommendation=(
                        "Atualize o OpenSSH para uma versão suportada. Verifique "
                        "independentemente a versão instalada no servidor."
                    ),
                    limitations=(
                        "O banner pode ser forçado ou personalizado; não confirma "
                        "a versão real do software instalado."
                    ),
                )
    return None


def assess_security(
    target: str,
    scan_results: list[tuple[str, int, ScanResult]],
    service_results: list[tuple[str, int, ServiceIdentification]],
    http_results: list[tuple[str, int, HttpObservation]],
) -> list[Finding]:
    """Executa todas as verificações de segurança sobre os resultados coletados.

    Retorna a lista de achados, ordenada por severidade (critical → info).
    """
    findings: list[Finding] = []

    # Índice de serviços por (target, port).
    services_by_target_port: dict[tuple[str, int], ServiceIdentification] = {}
    for address, port, identification in service_results:
        services_by_target_port[(address, port)] = identification

    # Índice de HTTP por (target, port).
    http_by_target_port: dict[tuple[str, int], HttpObservation] = {}
    for address, port, observation in http_results:
        http_by_target_port[(address, port)] = observation

    for address, port, result in scan_results:
        protocol = result.protocol
        state = result.state

        # Serviço identificado para esta porta (buscado antes das verificações
        # que dependem dele).
        identification = services_by_target_port.get((address, port))
        service_name = identification.service if identification else None

        # Verificação 1: protocolo sem criptografia.
        finding = check_unencrypted_protocol(
            target=address,
            port=port,
            protocol=protocol,
            state=state,
            service=service_name,
        )
        if finding:
            findings.append(finding)

        # Verificação 2: porta aberta não identificada (apenas se não há
        # serviço identificado).
        finding = check_unidentified_open_port(
            target=address,
            port=port,
            protocol=protocol,
            state=state,
            service=service_name,
        )
        if finding:
            findings.append(finding)

        # Verificação 4: serviço em porta não padrão.
        finding = check_service_on_non_standard_port(
            target=address,
            port=port,
            protocol=protocol,
            service=service_name,
        )
        if finding:
            findings.append(finding)

        # Verificação 5: versão antiga do SSH.
        if identification:
            evidence_items = tuple(
                (item.method, item.observation) for item in identification.evidence
            )
            finding = check_old_ssh_version(
                target=address,
                port=port,
                service=service_name,
                evidence_items=evidence_items,
            )
            if finding:
                findings.append(finding)

    # Verificação 6: HTTPS sem validação de certificado.
    for address, port, observation in http_results:
        finding = check_https_without_validation(
            target=address,
            port=port,
            observation=observation,
        )
        if finding:
            findings.append(finding)

    # Ordenar por severidade.
    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings.sort(key=lambda f: severity_order.get(f.severity, 99))
    return findings
