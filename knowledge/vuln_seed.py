"""Base inicial validada de vulnerabilidades de rede.

Cada registro foi validado contra fonte primaria (advisory do fabricante,
CNA ou projeto) antes de ser incluido. Correcoes obrigatorias da revisao
(AGENTS.md §2.1) ja estao aplicadas:

- CVE-2024-6387 afeta OpenSSH portable **8.5p1 ate 9.7p1 inclusive**
  (fonte primaria: release notes do OpenSSH 9.8). A faixa anterior de
  prefixos 1.x-7.x estava incorreta e foi descartada.
- CVE-2025-10230 exige tres condicoes simultaneas (wins support habilitado,
  wins hook definido, server role domain controller). A porta UDP 137
  isolada nao indica vulnerabilidade.
- CVE-2026-143152 nao pode ser confirmada por PCAP isolado.
- CVE-2024-26227 nao e confirmada pela exposicao da porta DNS: exige
  privilegios de consulta DNS (CVSS PR:H).
"""

from __future__ import annotations

from knowledge.vuln_models import (
    AffectedProduct,
    AffectedVersion,
    DetectionMethod,
    FixedVersion,
    Vulnerability,
    VulnerabilityCondition,
    VulnerabilityReference,
    VulnerabilitySource,
)


def _ref(url: str, kind: str, label: str = "") -> VulnerabilityReference:
    return VulnerabilityReference(url=url, kind=kind, label=label)  # type: ignore[arg-type]


def _openssh_regression() -> Vulnerability:
    """CVE-2024-6387 — faixa corrigida conforme source primaria."""
    return Vulnerability(
        cve_id="CVE-2024-6387",
        name="OpenSSH sshd signal handler race condition (regreSSHion)",
        description=(
            "Condicao de corrida no manipulador de sinal grace_alarm_handler() "
            "do sshd. Quando um cliente conecta mas nao completa a autenticacao "
            "dentro do LoginGraceTime, o kernel entrega SIGALRM e o handler chama "
            "syslog() e exit(), funcoes nao async-signal-safe, podendo corromper "
            "memoria e permitir execucao remota de codigo com privilegios de root."
        ),
        published_date="2024-07-01",
        updated_date=None,
        severity="high",
        cvss=8.1,
        cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
        cwe="CWE-362",
        vendor="OpenSSH",
        product="OpenSSH",
        component="sshd",
        affected_versions=(
            AffectedVersion(
                product=AffectedProduct(
                    vendor="OpenSSH", product="OpenSSH portable"
                ),
                version_spec=">= 8.5p1, <= 9.7p1",
                context=(
                    "Fonte primaria: release notes do OpenSSH 9.8, que declara "
                    "'versions between 8.5p1 and 9.7p1 (inclusive)'. Versoes "
                    "anteriores a 4.4p1 tambem sao afetadas salvo backport de "
                    "CVE-2006-5051/CVE-2008-4109."
                ),
            ),
        ),
        fixed_versions=(
            FixedVersion(
                product=AffectedProduct(
                    vendor="OpenSSH", product="OpenSSH portable"
                ),
                version_spec="9.8p1",
                backport_note=(
                    "Distribuicoes Linux frequentemente aplicam backport em "
                    "versoes mais antigas: a versao do banner nao prova a "
                    "versao compilada nem a ausencia do backport."
                ),
            ),
        ),
        conditions=(
            VulnerabilityCondition(
                description=(
                    "Sistema baseado em glibc (exploracao demonstrada em "
                    "32-bit com ASLR)"
                ),
            ),
            VulnerabilityCondition(
                description="LoginGraceTime diferente de zero (padrao 120 s)",
                requires_specific_config=True,
                config_example="LoginGraceTime 120",
            ),
            VulnerabilityCondition(
                description=(
                    "Multiplas conexoes simultaneas sem autenticacao "
                    "(media de 6-8 h de conexoes continuas)"
                ),
            ),
        ),
        impact=(
            "Execucao remota de codigo com privilegios de root; "
            "comprometimento completo do host."
        ),
        categories=("SSH", "Linux Kernel", "Network Services"),
        protocols=("SSH",),
        remote_detection="possible",
        exploitation_status="known_exploited",
        known_exploited=True,
        detection_methods=(
            DetectionMethod(
                name="banner-version-indication",
                description=(
                    "Leitura do banner SSH espontaneo (SSH-2.0-OpenSSH_X.Y) "
                    "para indicar versao do servidor."
                ),
                remote_detection="possible",
                limitations=(
                    "Banner pode ser forjado ou omitido",
                    "Nao distingue versao compilada de versao backportada",
                    "Nao confirma glibc nem ASLR do alvo",
                ),
            ),
        ),
        limitations=(
            "Versao do banner nao e prova definitiva de vulnerabilidade",
            "Backports de distribuidores podem corrigir versoes aparentemente vulneraveis",
            "Nao e possivel confirmar a condicao sem inventario autenticado no host",
        ),
        references=(
            _ref(
                "https://www.openssh.com/txt/release-9.8",
                "patch",
                "OpenSSH 9.8 release notes (fonte primaria)",
            ),
            _ref(
                "https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-6387",
                "cve",
            ),
            _ref(
                "https://blog.qualys.com/vulnerabilities-threat-research/2024/07/01/regresshion-remote-unauthenticated-code-execution-vulnerability-in-openssh-server",
                "advisory",
                "Qualys TRU advisory",
            ),
        ),
        source=VulnerabilitySource(
            kind="official",
            description="OpenSSH 9.8 release notes (fonte primaria do projeto)",
        ),
    )


def _samba_wins_hook() -> Vulnerability:
    """CVE-2025-10230 — exige tres condicoes simultaneas."""
    return Vulnerability(
        cve_id="CVE-2025-10230",
        name="Samba WINS hook command injection via NetBIOS names",
        description=(
            "Se um servidor Samba tem o servico WINS habilitado (desligado por "
            "padrao) e o parametro wins hook definido, o programa indicado por "
            "esse parametro e executado sempre que um nome WINS muda. O servidor "
            "WINS do Samba Active Directory Domain Controller nao validava os "
            "nomes passados ao wins hook, inserindo-os em uma string executada "
            "por shell."
        ),
        published_date="2025-11-07",
        updated_date=None,
        severity="critical",
        cvss=10.0,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        cwe="CWE-78",
        vendor="Samba",
        product="Samba",
        component="WINS server (AD DC)",
        affected_versions=(
            AffectedVersion(
                product=AffectedProduct(
                    vendor="Samba", product="Samba", component="AD DC"
                ),
                version_spec="all versions since 4.0",
                context=(
                    "Todas as versoes desde a 4.0, desde que as tres condicoes "
                    "de configuracao sejam satisfeitas."
                ),
            ),
        ),
        fixed_versions=(
            FixedVersion(
                product=AffectedProduct(vendor="Samba", product="Samba"),
                version_spec="4.23.2, 4.22.5, 4.21.9",
                backport_note="Releases de seguranca das tres series ativas.",
            ),
        ),
        conditions=(
            VulnerabilityCondition(
                description="wins support habilitado em smb.conf",
                requires_specific_config=True,
                config_example="wins support = yes",
            ),
            VulnerabilityCondition(
                description="wins hook definido com programa externo",
                requires_specific_config=True,
                config_example="wins hook = /path/to/program",
            ),
            VulnerabilityCondition(
                description=(
                    "server role = active directory domain controller "
                    "(member/standalone usam outro servidor WINS, nao afetado)"
                ),
                requires_specific_config=True,
                config_example="server role = active directory domain controller",
            ),
        ),
        impact=(
            "Execucao remota de codigo nao autenticada como o processo Samba."
        ),
        categories=("SMB", "Network Services"),
        protocols=("NetBIOS", "WINS"),
        remote_detection="possible",
        exploitation_status="none_observed",
        known_exploited=False,
        detection_methods=(
            DetectionMethod(
                name="wins-port-indication",
                description=(
                    "Identificacao da porta UDP 137 aberta como indicacao de "
                    "servico WINS/NetBIOS."
                ),
                remote_detection="possible",
                limitations=(
                    "Porta 137 aberta nao confirma Samba nem AD DC",
                    "Nao observa wins support, wins hook nem server role",
                    "Uma indicacao compativel nao satisfaz as tres condicoes",
                ),
            ),
        ),
        limitations=(
            "A deteccao remota so pode indicar um servico WINS presente",
            "Sem inventario autenticado do smb.conf nao e possivel confirmar",
            "WINS e desligado por padrao: ausencia da porta nao prova ausencia de Samba",
        ),
        references=(
            _ref(
                "https://www.samba.org/samba/security/CVE-2025-10230.html",
                "advisory",
                "Samba security advisory (fonte primaria)",
            ),
            _ref(
                "https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2025-10230",
                "cve",
            ),
        ),
        source=VulnerabilitySource(
            kind="official",
            description="Samba security advisory (fonte primaria)",
        ),
    )


def _linux_tcp_fin_uaf() -> Vulnerability:
    """CVE-2026-143152 — PCAP isolado nao confirma (limitacao explicita)."""
    return Vulnerability(
        cve_id="CVE-2026-143152",
        name="Linux kernel TCP receive coalescing use-after-free after FIN",
        description=(
            "Falha na coalescencia de segmentos TCP no kernel Linux: um "
            "segmento adicional pode ser agregado a um skb que ja carrega FIN. "
            "Cada FIN extra avanca end_seq, mas tcp_flags mantem um unico bit "
            "FIN, fazendo a contabilidade de sequencia divergir. Com tres ou "
            "mais FINs agregados, tcp_inq() reporta dados disponiveis apos a "
            "fila de recepcao estar vazia, resultando em use-after-free no "
            "caminho de recebimento kTLS de software (e em TCP_ZEROCOPY_RECEIVE)."
        ),
        published_date="2026-12-03",
        updated_date=None,
        severity="critical",
        cvss=9.8,
        cvss_vector=None,
        cwe=None,
        vendor="Linux",
        product="Linux kernel",
        component="net/ipv4/tcp_input.c",
        affected_versions=(
            AffectedVersion(
                product=AffectedProduct(vendor="Linux", product="Linux kernel"),
                version_spec="< 7.4-rc3 (com fix 1c46780dec48)",
                context=(
                    "Fix upstream 1c46780dec48 em v7.4-rc3; backports "
                    "0fad9b99568a (6.18.66) e c9484616ef9b (7.3.7). "
                    "Ainda nao presente em 6.12, 6.6 ou 6.1."
                ),
            ),
        ),
        fixed_versions=(
            FixedVersion(
                product=AffectedProduct(vendor="Linux", product="Linux kernel"),
                version_spec="1c46780dec48 (v7.4-rc3)",
                backport_note=(
                    "Backported em 6.18.66 (0fad9b99568a) e 7.3.7 "
                    "(c9484616ef9b). Nao disponivel em 6.12/6.6/6.1."
                ),
            ),
        ),
        conditions=(
            VulnerabilityCondition(
                description=(
                    "Host com kTLS receive habilitado (CONFIG_TLS + TLS_RX) "
                    "ou TCP_ZEROCOPY_RECEIVE"
                ),
                requires_specific_config=True,
                config_example="CONFIG_TLS=y com TLS_RX ativo",
            ),
            VulnerabilityCondition(
                description=(
                    "Atacante remoto atuando como peer TLS do socket afetado"
                ),
            ),
        ),
        impact=(
            "Use-after-free no kernel; leitura de memoria liberada, potencial "
            "corrupcao de memoria ou negacao de servico."
        ),
        categories=("TCP/IP", "Linux Kernel", "Packet Processing"),
        protocols=("TCP",),
        remote_detection="inconclusive",
        exploitation_status="none_observed",
        known_exploited=False,
        detection_methods=(
            DetectionMethod(
                name="pcap-behavior-indication",
                description=(
                    "Observacao de padroes de trafego (multiplos FINs, "
                    "reordenacao) em captura de pacotes."
                ),
                remote_detection="inconclusive",
                requires_lab_validation=True,
                limitations=(
                    "Um PCAP isolado nao confirma coalescencia interna de SKBs",
                    "Nao observa o estado interno do kernel (copied_seq, "
                    "tcp_inq) nem o uso de kTLS/TCP_ZEROCOPY_RECEIVE",
                    "Observacao de trafego != confirmacao de vulnerabilidade",
                ),
            ),
        ),
        limitations=(
            "PCAP isolado nao consegue comprovar coalescencia de SKBs "
            "nem use-after-free no kernel",
            "Confirmacao exige identificacao do ambiente (versao do kernel, "
            "kTLS habilitado) e validacao em laboratorio",
        ),
        references=(
            _ref(
                "https://github.com/google/osv-scalibr/issues/2194",
                "other",
                "Publicacao pelo Linux kernel CNA (GHSA-6545-rm8g-rqmv)",
            ),
            _ref(
                "https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-143152",
                "cve",
            ),
        ),
        source=VulnerabilitySource(
            kind="secondary",
            description=(
                "Registro CVE + relatos da comunidade sobre o fix upstream; "
                "advisory primario do kernel ainda nao localizado"
            ),
        ),
    )


def _windows_dns_rce() -> Vulnerability:
    """CVE-2024-26227 — porta DNS exposta nao confirma vulnerabilidade."""
    return Vulnerability(
        cve_id="CVE-2024-26227",
        name="Windows DNS Server remote code execution (use after free)",
        description=(
            "Use after free no processamento de pacotes DNS pelo servidor DNS "
            "do Windows. Um atacante com privilegios para consultar o servico "
            "DNS pode enviar pacotes especialmente criados para execucao remota "
            "de codigo. A exposicao da porta 53 nao confirma a vulnerabilidade: "
            "sao exigidos privilegios de consulta DNS."
        ),
        published_date="2024-04-09",
        updated_date=None,
        severity="high",
        cvss=7.2,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H",
        cwe="CWE-416",
        vendor="Microsoft",
        product="Windows Server",
        component="DNS Server",
        affected_versions=(
            AffectedVersion(
                product=AffectedProduct(
                    vendor="Microsoft", product="Windows Server 2016"
                ),
                version_spec="< 10.0.14393.6897",
            ),
            AffectedVersion(
                product=AffectedProduct(
                    vendor="Microsoft", product="Windows Server 2019"
                ),
                version_spec="< 10.0.17763.5696",
            ),
            AffectedVersion(
                product=AffectedProduct(
                    vendor="Microsoft", product="Windows Server 2022"
                ),
                version_spec="< 10.0.20348.2402",
            ),
        ),
        fixed_versions=(
            FixedVersion(
                product=AffectedProduct(
                    vendor="Microsoft", product="Windows Server 2016"
                ),
                version_spec="10.0.14393.6897",
            ),
            FixedVersion(
                product=AffectedProduct(
                    vendor="Microsoft", product="Windows Server 2019"
                ),
                version_spec="10.0.17763.5696",
            ),
            FixedVersion(
                product=AffectedProduct(
                    vendor="Microsoft", product="Windows Server 2022"
                ),
                version_spec="10.0.20348.2402",
            ),
        ),
        conditions=(
            VulnerabilityCondition(
                description="Privilegios para consultar o servico DNS (CVSS PR:H)",
                requires_authenticated_access=True,
            ),
            VulnerabilityCondition(
                description="Servico DNS Server ativo no alvo",
            ),
        ),
        impact=(
            "Execucao remota de codigo com privilegios elevados no "
            "servidor DNS."
        ),
        categories=("DNS", "Windows Networking", "Network Services"),
        protocols=("DNS",),
        remote_detection="possible",
        exploitation_status="none_observed",
        known_exploited=False,
        detection_methods=(
            DetectionMethod(
                name="dns-port-indication",
                description=(
                    "Identificacao da porta 53 (UDP/TCP) aberta como indicacao "
                    "de servidor DNS ativo."
                ),
                remote_detection="possible",
                requires_authenticated_inventory=True,
                limitations=(
                    "Porta 53 aberta nao identifica Windows DNS Server",
                    "Nao confirma privilegios de consulta DNS nem timing",
                    "Versao do Windows Server nao e observavel remotamente",
                ),
            ),
        ),
        limitations=(
            "Exposicao da porta DNS nao e confirmacao de vulnerabilidade",
            "Identificacao remota do produto e da versao e limitada",
        ),
        references=(
            _ref(
                "https://msrc.microsoft.com/update-guide/en-US/advisory/CVE-2024-26227",
                "advisory",
                "Microsoft MSRC advisory (fonte primaria)",
            ),
            _ref(
                "https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-26227",
                "cve",
            ),
        ),
        source=VulnerabilitySource(
            kind="official",
            description="Microsoft MSRC advisory (fonte primaria)",
        ),
    )


def build_seed_vulnerabilities() -> list[Vulnerability]:
    """Return the validated initial records (idempotent when persisted)."""
    return [
        _openssh_regression(),
        _samba_wins_hook(),
        _linux_tcp_fin_uaf(),
        _windows_dns_rce(),
    ]
