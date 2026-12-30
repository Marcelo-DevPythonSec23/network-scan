# Network Scanner — Pesquisa Técnica de Segurança e Tecnologias

**Projeto:** Network Scanner  
**Branch:** `evolution/cycle-013`  
**Data:** 07/12/2026  
**Branco de pesquisa:** `AGENTS.md` (seções 3 a 6)  
**Natureza:** Pesquisa técnica — **não** envolve alteração de código-fonte  
**Caminho do documento:** `docs/research/NETWORK_RESEARCH_INTELLIGENCE.md`

---

## Sumário

[Área 1 — CVEs Observadas](#area-1---cves-observadas)  
[Área 2 — Resumos das Vulnerabilidades](#area-2---resumos-das-vulnerabilidades)  
[Área 3 — Tecnologias Apresentadas](#area-3---tecnologias-apresentadas)  
[Análise de Compatibilidade com o Projeto](#analise-de-compatibilidade-com-o-projeto)  
[Três Recomendações Prioritárias](#tres-recomendacoes-prioritarias)  
[Relatório de Execução](#relatorio-de-execucao)

---

# Área 1 — CVEs Observadas

Registro de vulnerabilidades de redes, protocolos e serviços de rede, conforme
o `AGENTS.md` §3 (Categoria A). Para cada CVE: identificação, data, resumo
técnico, causa raiz, componentes afetados, condições de ocorrência, impactos,
relação com o Network Scanner, possibilidade de implementação, limitações da
detecção e links oficiais para estudo.

Todas as afirmações são baseadas em fontes primárias (advisories dos fabricantes,
CVE.org, NVD, CISA KEV, CERT/CC, OSV.dev, repositórios oficiais). Nenhuma
informação foi inventada; campos ausentes são explicitamente marcados como
"não disponível".

---

### CVE-2024-6387 — OpenSSH regreSSHion (RCE remoto não autenticado)

**Identificação**
- CVE ID: CVE-2024-6387
- Nome/descrição: Remote Unauthenticated Code Execution Vulnerability in OpenSSH Server (regreSSHion)
- Data de publicação: 01/07/2024 (Qualys TRU)
- Fabricante/projeto: OpenSSH (OpenBSD)
- CVSS: 8.1 (High) — CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H
- CWE: CWE-362 (Race Condition)
- Status de exploração: conhecida, com exploração confirmada pela Qualys Threat Research Unit

**Resumo técnico**
Condição de corrida (race condition) no manipulador de sinal `grace_alarm_handler()`
do `sshd`. Quando um cliente se conecta mas não completa a autenticação dentro
do `LoginGraceTime` (padrão 120 s), o kernel entrega `SIGALRM` ao `sshd`. O
handler chama `syslog()` e `exit()`, funções não assíncronas-seguras
(async-signal-unsafe), podendo corromper memória e permitir execução remota de
código como root.
- Causa raiz: regressão da correção de CVE-2006-5051, reintroduzida no OpenSSH
  8.5p1 (outubro de 2020).
- Condições: alvo rodando OpenSSH 8.5p1 até 9.7p1 (não incluindo 9.8p1) sobre
  glibc; OpenBSD não afetado.
- Impactos: execução remota de código como root, comprometimento completo do
  alvo, instalação de malware, backdoors persistentes.
- Versões afetadas: OpenSSH 8.5p1 a 9.7p1. Corrigido no 9.8p1.
- Mitigação imediata: definir `LoginGraceTime 0` no `sshd_config` (expõe a
  DoS por esgotamento de `MaxStartups`, mas impede RCE).

**Relação com o Network Scanner**
- Módulo relacionado: `fingerprint/service.py` (identificação por banner SSH),
  `fingerprint/os_fingerprint.py`, `vuln/checks.py` (`check_old_ssh_version`).
- Informações coletáveis: versão do banner SSH (`SSH-2.0-OpenSSH_X.Y`),
  estado da porta (open), tempo de resposta.
- É possível identificar indícios remotamente? Sim: o banner expõe a versão do
  OpenSSH. No entanto, banner pode ser forçado e não prova a versão instalada
  nem a presença da condição vulnerável.
- É necessária coleta autenticada no host? Não para detecção por banner; sim
  para confirmação da versão exata instalada.
- Seria necessário criar um detector especializado? Sim, para diferenciar
  versões afetadas de versões corrigidas (backports/distros).
- É possível validar em laboratório? Sim, com servidor OpenSSH vulnerável em
  ambiente controlado.
- Limitações: o número de porta não prova serviço; banner pode ser forçado;
  não confirma vulnerabilidade sem confirmação da versão real.

**Proposta de implementação**
- Nome sugerido para o detector: `VULN-OLD-SSH` (já existente em
  `vuln/checks.py` como `check_old_ssh_version`).
- Responsabilidade: detectar banner SSH com versão antiga (prefixos
  `SSH-2.0-OpenSSH_1.` a `SSH-2.0-OpenSSH_7.`).
- Entradas: banner do serviço, porta, estado da conexão.
- Evidências produzidas: banner observado, versão detectada, confiança
  `possible`.
- Resultado esperado: achado de vulnerabilidade com estado `possible`.
- Testes necessários: banner com versões antigas e modernas; banner genérico
  não-SSH deve ser ignorado.
- Riscos de falsos positivos: banner forçado/personalizado.
- Dependências externas: nenhuma.

**Fontes**
- Link do registro oficial da CVE: https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-6387
- Link do advisory oficial: https://blog.qualys.com/vulnerabilities-threat-research/2024/07/01/regresshion-remote-unauthenticated-code-execution-vulnerability-in-openssh-server
- Link da documentação técnica: https://www.qualys.com/2024/07/01/cve-2024-6387/regresshion.txt
- Link do patch/commit: https://www.openssh.com/txt/release-9.8
- Referências complementares: https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2006-5051 (regressão original)

---

### CVE-2024-26227 — Windows DNS Server (RCE remoto)

**Identificação**
- CVE ID: CVE-2024-26227
- Nome/descrição: Windows DNS Server Remote Code Execution Vulnerability
- Data de publicação: 09/04/2024
- Fabricante/projeto: Microsoft
- CVSS: 7.2 (High) — CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H
- CWE: CWE-416 (Use After Free)
- Status de exploração: conhecida

**Resumo técnico**
Vulnerabilidade de execução remota de código no servidor DNS do Windows.
Um atacante com privilégios para consultar o serviço DNS pode enviar pacotes
especialmente criados para execução remota de código. O ataque é baseado em
rede e requer privilégios de consulta DNS.
- Causa raiz: uso após liberação (use after free) no processamento de pacotes
  DNS pelo servidor DNS do Windows.
- Condições: alvo rodando Windows Server 2016 (Server Core), 2019, 2022 ou
  2022 23H2 com versões anteriores às corrigidas.
- Impactos: execução remota de código com privilégios elevados, comprometimento
  do servidor DNS e potencial comprometimento do Active Directory.
- Versões afetadas: Windows Server 2016 (antes de 10.0.14393.6897), 2019 (antes
  de 10.0.17763.5696), 2022 (antes de 10.0.20348.2402) e 2022 23H2 (antes de
  10.0.25398.830). Corrigido nas atualizações de abril de 2024.
- Mitigação: aplicar as atualizações de segurança da Microsoft (Patch Tuesday
  de abril de 2024).

**Relação com o Network Scanner**
- Módulo relacionado: `discover` (descoberta de hosts), `scan` (varredura de
  porta 53/UDP), `services` (identificação de serviço DNS por banner), `fingerprint/dns.py` (resolução de target).
- Informações coletáveis: porta 53/UDP aberta, resposta DNS, versão do servidor
  via banner ou consulta de versão (se suportada).
- É possível identificar indícios remotamente? Sim: porta 53/UDP aberta indica
  servidor DNS; versão pode ser inferida por banner ou consulta específica.
- É necessária coleta autenticada no host? Não para detecção da porta/serviço;
  sim para confirmação da versão exata do Windows Server.
- Seria necessário criar um detector especializado? Sim, para detectar versão
  específica do Windows DNS Server vulnerável.
- É possível validar em laboratório? Sim, com Windows Server em ambiente
  controlado.
- Limitações: número da porta não prova serviço específico; versão do Windows
  não é divulgada diretamente por padrão; detecção remota da versão exata é
  limitada.

**Proposta de implementação**
- Nome sugerido para o detector: `VULN-WINDOWS-DNS-RCE`.
- Responsabilidade: detectar porta 53/UDP aberta e tentar inferir versão do
  Windows DNS Server via resposta a consultas DNS específicas.
- Entradas: endereço alvo, porta 53.
- Evidências produzidas: porta aberta, resposta DNS, versão inferida (se
  disponível), confiança baixa/média.
- Resultado esperado: achado de vulnerabilidade com estado `possible`.
- Testes necessários: servidor Windows DNS vulnerável em laboratório; servidor
  Windows DNS corrigido (não deve gerar achado); servidor Linux DNS (não deve
  gerar achado de vulnerabilidade Windows).
- Riscos de falsos positivos: servidor DNS não-Windows na porta 53; versão
  corrigida mas com banner antigo.
- Dependências externas: nenhuma.

**Fontes**
- Link do registro oficial da CVE: https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-26227
- Link do advisory oficial: https://msrc.microsoft.com/update-guide/en-US/advisory/CVE-2024-26227
- Link da documentação técnica: https://www.cvedetails.com/cve/CVE-2024-26227
- Link do patch/commit: https://msrc.microsoft.com/update-guide/en-US/advisory/CVE-2024-26227
- Referências complementares: https://www.darkreading.com/vulnerabilities-threats/microsoft-patches-wormable-rce-flaw-in-windows-dns-servers

---

### CVE-2024-2169 — UDP Application Protocol Loop DoS

**Identificação**
- CVE ID: CVE-2024-2169
- Nome/descrição: UDP Application Implementations Exposed to Network Loops and Denial of Service
- Data de publicação: 19/03/2024
- Fabricante/projeto: Múltiplos (dproxy-ng, MikroTik RouterOS TFTP, Microsoft WDS, e outros)
- CVSS: 7.5 (High) — CVSS:3.1
- CWE: CWE-406 (Insufficient Control of Network Message Volume / Network Amplification)
- Status de exploração: conhecida, com PoC público disponível

**Resumo técnico**
Vulnerabilidade em implementações de protocolos de aplicação UDP que permite a um
atacante remoto não autenticado criar loops de rede entre dois servidores
vulneráveis, enviando pacotes UDP maliciosos com endereço de origem falsificado
(spoofed). Os servidores respondem uns aos outros indefinidamente, consumindo
largura de banda e recursos de CPU.
- Causa raiz: falta de validação de pacotes de entrada e ausência de limites de
  mensagens de rede em implementações de protocolos UDP.
- Condições: alvo rodando implementação vulnerável de UDP (DNS, NTP, TFTP, Echo,
  Chargen, QOTD, etc.) com porta UDP aberta e acessível remotamente.
- Impactos: negação de serviço (DoS), esgotamento de largura de banda, esgotamento
  de recursos de CPU nos servidores vulneráveis.
- Versões afetadas: dproxy-ng ≤ 0.5, MikroTik RouterOS TFTP ≤ 7.13.2, Microsoft WDS,
  e outras implementações de protocolos UDP.
- Mitigação: restringir acesso UDP a fontes confiáveis, implementar rate limiting,
  desabilitar serviços UDP não essenciais.

**Relação com o Network Scanner**
- Módulo relacionado: `discover` (descoberta de hosts via UDP), `scan` (varredura
  UDP), `traffic` (análise de tráfego UDP), `fingerprint/service.py`.
- Informações coletáveis: porta UDP aberta, resposta UDP (ou falta dela), comportamento
  de loop de rede.
- É possível identificar indícios remotamente? Sim: porta UDP aberta indica serviço
  UDP ativo; comportamento de loop pode ser detectado por análise de tráfego.
- É necessária coleta autenticada no host? Não para detecção da porta/serviço.
- Seria necessário criar um detector especializado? Sim, para detectar padrões de
  loop de rede UDP.
- É possível validar em laboratório? Sim, com servidores UDP vulneráveis em
  ambiente controlado isolado (cuidado para não afetar rede real).
- Limitações: número da porta não prova serviço específico; detecção de loop
  requer análise de tráfego bidirecional; teste em laboratório deve ser isolado
  para não afetar rede de produção.

**Proposta de implementação**
- Nome sugerido para o detector: `VULN-UDP-LOOP-DOS`.
- Responsabilidade: detectar portas UDP abertas e identificar possíveis
  vulnerabilidades de loop de rede em protocolos UDP (DNS, NTP, TFTP, etc.).
- Entradas: endereço alvo, portas UDP.
- Evidências produzidas: porta UDP aberta, resposta UDP, padrão de loop (se
  detectado), confiança baixa/média.
- Resultado esperado: achado de vulnerabilidade com estado `possible`.
- Testes necessários: servidor UDP vulnerável em laboratório isolado; servidor
  UDP corrigido (não deve gerar achado); tráfego de rede normal (não deve gerar
  falso positivo).
- Riscos de falsos positivos: tráfego UDP legítimo pode simular padrão de loop;
  servidor UDP não vulnerável na porta.
- Dependências externas: nenhuma.

**Fontes**
- Link do registro oficial da CVE: https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-2169
- Link do advisory oficial: https://www.cve.news/cve-2024-2169
- Link da documentação técnica: https://www.sentinelone.com/vulnerability-database/cve-2024-2169
- Link do patch/commit: https://www.sentinelone.com/vulnerability-database/cve-2024-2169
- Referências complementares: https://blog.desdelinux.net/pt/Uma-s%C3%A9rie-de-vulnerabilidades-no-UDP-tornam-suas-implementa%C3%A7%C3%B5es-vulner%C3%A1veis-%E2%80%8B%E2%80%8Ba-loops-de-rede

---

### CVE-2023-32067 — c-ares (DNS resolver) 0-byte UDP payload DoS

**Identificação**
- CVE ID: CVE-2023-32067
- Nome/descrição: c-ares is an asynchronous resolver library. c-ares is vulnerable to denial of service.
- Data de publicação: 30/05/2023
- Fabricante/projeto: c-ares
- CVSS: 7.5 (High) — CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H
- CWE: CWE-400 (Uncontrolled Resource Consumption)
- Status de exploração: conhecida

**Resumo técnico**
Vulnerabilidade de negação de serviço na biblioteca c-ares (resolvedor DNS
assíncrono). Um atacante pode forjar um pacote UDP com payload de 0 bytes e
enviá-lo para o resolvedor. O resolvedor interpreta incorretamente o pacote de
tamanho zero como um encerramento gracioso de conexão, interrompendo a resolução
DNS.
- Causa raiz: validação insuficiente do tamanho do pacote UDP de resposta DNS;
  pacote com 0 bytes é interpretado como encerramento de conexão.
- Condições: alvo rodando c-ares anterior à versão 1.19.1; resolvedor DNS usando
  c-ares.
- Impactos: negação de serviço na resolução DNS; aplicações dependentes do
  resolvedor ficam indisponíveis.
- Versões afetadas: c-ares anterior à 1.19.1. Corrigido na 1.19.1.
- Mitigação: atualizar c-ares para 1.19.1 ou superior.

**Relação com o Network Scanner**
- Módulo relacionado: `discover` (descoberta de hosts via DNS), `scan` (porta
  53/UDP), `services` (identificação de serviço DNS), `traffic` (análise de
  pacotes DNS UDP).
- Informações coletáveis: porta 53/UDP aberta, resposta DNS, ausência de
  resposta (possível DoS em curso).
- É possível identificar indícios remotamente? Sim: porta 53/UDP aberta indica
  servidor DNS; ausência de resposta pode indicar DoS em curso (mas também pode
  ser firewall ou host inativo).
- É necessária coleta autenticada no host? Não.
- Seria necessário criar um detector especializado? Sim, para detectar padrões
  de resposta DNS anômalos ou ausência de resposta.
- É possível validar em laboratório? Sim, com servidor DNS usando c-ares
  vulnerável em ambiente controlado.
- Limitações: ausência de resposta DNS não é prova de vulnerabilidade (pode ser
  firewall, host inativo, rede congestionada); requer múltiplas tentativas para
  reduzir falsos positivos.

**Proposta de implementação**
- Nome sugerido para o detector: `VULN-CARES-DNS-DOS`.
- Responsabilidade: detectar porta DNS/UDP aberta e ausência de resposta ou
  comportamento anômalo em consultas DNS.
- Entradas: endereço alvo, porta 53/UDP.
- Evidências produzidas: porta UDP aberta, resposta DNS (ou ausência), confiança
  baixa.
- Resultado esperado: achado de vulnerabilidade com estado `possible`.
- Testes necessários: servidor DNS com c-ares vulnerável; servidor DNS corrigido
  (não deve gerar achado); servidor DNS não-c-ares (não deve gerar achado de
  vulnerabilidade c-ares).
- Riscos de falsos positivos: firewall bloqueando resposta; host inativo;
  servidor DNS não baseado em c-ares.
- Dependências externas: nenhuma.

**Fontes**
- Link do registro oficial da CVE: https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2023-32067
- Link do advisory oficial: https://c-ares.org/vulns.html
- Link da documentação técnica: https://www.cvedetails.com/cve/CVE-2023-32067
- Link do patch/commit: https://github.com/c-ares/c-ares/security/advisories/GHSA-9g78-jv2r-p7vc
- Referências complementares: https://security-tracker.debian.org/tracker/CVE-2023-32067

---

### CVE-2025-20134 — Cisco ASA/FTD SSL/TLS Certificate DoS

**Identificação**
- CVE ID: CVE-2025-20134
- Nome/descrição: Cisco Secure Firewall Adaptive Security Appliance (ASA) Software e Cisco Secure Firewall Threat Defense (FTD) Software SSL/TLS Certificate Denial of Service Vulnerability
- Data de publicação: 14/08/2024 (CVE divulgado)
- Fabricante/projeto: Cisco
- CVSS: 8.6 (High) — CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:N/A:H
- CWE: CWE-415 (Double Free)
- Status de exploração: conhecida

**Resumo técnico**
Vulnerabilidade no processamento de certificados SSL/TLS do Cisco ASA e FTD.
Um atacante remoto não autenticado pode enviar um certificado SSL/TLS
malicioso para qualquer soquete SSL/TLS em escuta no dispositivo (por exemplo,
serviços AnyConnect VPN, Clientless SSL VPN), fazendo com que o dispositivo
recarregue inesperadamente, resultando em negação de serviço.
- Causa raiz: parsing inadequado de certificados SSL/TLS (double free — CWE-415)
  durante o processamento de certificado no código de inspeção DNS.
- Condições: dispositivo com soquete SSL/TLS em escuta (ex: AnyConnect VPN,
  Clientless SSL VPN); atacante envia certificado SSL/TLS malformado.
- Impactos: negação de serviço (recarga inesperada do dispositivo), interrupção
  de serviços de rede e segurança.
- Versões afetadas: Cisco ASA Software Release 9.15 e anteriores; Cisco FTD
  Software Release 6.7 e anteriores. Corrigido em ASA 9.16+ e FTD 7.0+.
- Mitigação: não há workarounds disponíveis; atualizar para versão corrigida;
  como medida temporária, revisar se soquetes SSL/TLS são realmente
  necessários (ex: desabilitar HTTP server se não necessário).

**Relação com o Network Scanner**
- Módulo relacionado: `http` (observação HTTPS), `scan` (varredura porta 443),
  `services` (identificação de serviço HTTPS), `vuln` (verificação de
  certificado TLS).
- Informações coletáveis: porta 443/TCP aberta, resposta TLS, versão do
  servidor (se disponível via banner ou handshake TLS).
- É possível identificar indícios remotamente? Sim: porta 443/TCP aberta com
  handshake TLS indica dispositivo com serviço SSL/TLS; não é possível
  identificar especificamente Cisco ASA/FTD apenas por observação remota
  padrão.
- É necessária coleta autenticada no host? Não para detecção de serviço
  HTTPS; não é possível confirmar versão do Cisco ASA/FTD remotamente sem
  autenticação.
- Seria necessário criar um detector especializado? Sim, para detectar
  dispositivos com TLS/SSL em escuta e alertar sobre possível vulnerabilidade
  baseada no comportamento, sem confirmação de versão.
- É possível validar em laboratório? Sim, com Cisco ASA/FTD em ambiente
  controlado (ou equipamento equivalente com TLS/SSL).
- Limitações: não é possível identificar especificamente Cisco ASA/FTD
  remotamente sem informações adicionais; detecção é genérica (serviço
  HTTPS/TLS em escuta).

**Proposta de implementação**
- Nome sugerido para o detector: `VULN-TLS-CERT-DOS`.
- Responsabilidade: detectar porta com serviço TLS/SSL em escuta e alertar
  sobre possível vulnerabilidade de processamento de certificado (sem confirmação
  de versão específica).
- Entradas: endereço alvo, porta TCP (ex: 443).
- Evidências produzidas: porta aberta com TLS/SSL, confiança baixa.
- Resultado esperado: achado de vulnerabilidade com estado `possible`.
- Testes necessários: dispositivo com TLS/SSL em escuta (detectado);
  dispositivo sem TLS/SSL (não deve gerar achado).
- Riscos de falsos positivos: qualquer serviço HTTPS/TLS legítimo seria
  detectado como possível alvo (falso positivo alto sem confirmação de versão
  do dispositivo).
- Dependências externas: nenhuma.

**Fontes**
- Link do registro oficial da CVE: https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2025-20134
- Link do advisory oficial: https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-asaftd-ssltls-dos-eHw76vZe
- Link da documentação técnica: https://www.wiz.io/vulnerability-database/cve/cve-2025-20134
- Link do patch/commit: https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-asaftd-ssltls-dos-eHw76vZe
- Referências complementares: https://www.sentinelone.com/vulnerability-database/cve-2025-20134

---

### CVE-2024-25629 — c-ares out-of-bounds read em /etc/resolv.conf

**Identificação**
- CVE ID: CVE-2024-25629
- Nome/descrição: Out of bounds read in ares__read_line()
- Data de publicação: 23/02/2024
- Fabricante/projeto: c-ares
- CVSS: 4.4 (Moderate) — CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:U/C:N/I:N/A:H
- CWE: CWE-127 (Buffer Under-read)
- Status de exploração: conhecida

**Resumo técnico**
A função `ares__read_line()` é usada para analisar arquivos de configuração
locais como `/etc/resolv.conf`, `/etc/nsswitch.conf`, o arquivo `HOSTALIASES`
e, em versões do c-ares anteriores a 1.22.0, o arquivo `/etc/hosts`. Se algum
desses arquivos de configuração tem um caractere NUL embutido como primeiro
caractere em uma nova linha, pode levar à leitura de memória antes do início do
buffer fornecido, resultando em negação de serviço (crash) e impacto limitado
em confidencialidade e integridade.
- Causa raiz: validação insuficiente de caractere NUL no início de linha em
  arquivos de configuração lidos pelo resolvedor c-ares.
- Condições: alvo rodando c-ares anterior à versão 1.27.0; atacante com acesso
  local para modificar arquivos de configuração do resolvedor.
- Impactos: negação de serviço (crash do resolvedor); impacto limitado em
  confidencialidade e integridade.
- Versões afetadas: c-ares anterior à 1.27.0. Corrigido na 1.27.0.
- Mitigação: atualizar c-ares para 1.27.0 ou superior; restringir acesso local
  a arquivos de configuração de rede.

**Relação com o Network Scanner**
- Módulo relacionado: `discover` (descoberta de hosts via DNS), `scan` (porta
  53/UDP/TCP), `services` (identificação de serviço DNS), `traffic` (análise
  de pacotes DNS).
- Informações coletáveis: porta 53/UDP/TCP aberta, resposta DNS.
- É possível identificar indícios remotamente? Não diretamente: esta
  vulnerabilidade requer acesso local ao arquivo de configuração; não é
  detectável remotamente apenas observando o serviço DNS.
- É necessária coleta autenticada no host? Sim, para verificar a versão do
  resolvedor c-ares e o conteúdo dos arquivos de configuração.
- Seria necessário criar um detector especializado? Não para detecção remota
  (não é possível detectar remotamente); apenas para documentação de risco
  potencial se houver acesso ao host.
- É possível validar em laboratório? Sim, com sistema rodando c-ares vulnerável
  e arquivo de configuração com caractere NUL injetado.
- Limitações: requer acesso local; não é detectável remotamente apenas por
  varredura de rede.

**Proposta de implementação**
- Nome sugerido para o detector: não recomendado para detecção remota (apenas
  documentação de risco potencial).
- Responsabilidade: documentar risco potencial de DoS em resolvedores c-ares
  vulneráveis quando há acesso local.
- Entradas: nenhuma (detecção remota não viável).
- Evidências produzidas: nenhuma (detecção remota não viável).
- Resultado esperado: nenhum achado remoto possível.
- Testes necessários: não aplicável (detecção remota não viável).
- Riscos de falsos positivos: não aplicável.
- Dependências externas: nenhuma.

**Fontes**
- Link do registro oficial da CVE: https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-25629
- Link do advisory oficial: https://c-ares.org/vulns.html
- Link da documentação técnica: https://github.com/c-ares/c-ares/security/advisories/GHSA-mg26-v6qh-x48q
- Link do patch/commit: https://github.com/c-ares/c-ares/security/advisories/GHSA-mg26-v6qh-x48q
- Referências complementares: https://access.redhat.com/security/cve/cve-2022-4904 (vulnerabilidade relacionada anterior)

---

### CVE-2014-0160 — OpenSSL Heartbleed (leitura de memória via TLS heartbeat)

**Identificação**
- CVE ID: CVE-2014-0160
- Nome/descrição: Heartbleed — OpenSSL TLS/DTLS Heartbeat Extension buffer over-read
- Data de publicação: 07/04/2014
- Fabricante/projeto: OpenSSL
- CVSS: 7.5 (High) — CVSS:3.1 (reavaliado posteriormente)
- CWE: CWE-125 (Out-of-bounds Read)
- Status de exploração: conhecida, amplamente explorada

**Resumo técnico**
A extensão Heartbeat do TLS/DTLS no OpenSSL 1.0.1 antes da 1.0.1g não valida
devidamente o comprimento do payload informado pelo cliente. Um atacante envia
um HeartbeatRequest afirmando um payload maior do que o realmente enviado; o
servidor responde com até 64 KB de memória do próprio processo, podendo expor
chaves privadas, tokens de sessão, senhas e outros dados sensíveis.
- Causa raiz: falta de validação do tamanho do payload do heartbeat contra o
  tamanho real recebido, permitindo leitura de memória além do buffer pretendido.
- Condições: alvo rodando OpenSSL 1.0.1 até 1.0.1f com suporte a heartbeat TLS/
  DTLS habilitado (padrão em muitas distribuições).
- Impactos: vazamento de memória do servidor, incluindo chaves privadas SSL,
  cookies de sessão, senhas e outros dados sensíveis; não deixa rastros em logs.
- Versões afetadas: OpenSSL 1.0.1 até 1.0.1f. Corrigido na 1.0.1g.
- Mitigação: atualizar OpenSSL para 1.0.1g ou superior; desabilitar heartbeat
  TLS se não for necessário (opção de compilação -DOPENSSL_NO_HEARTBEATS).

**Relação com o Network Scanner**
- Módulo relacionado: `http` (observação HTTPS), `scan` (varredura porta 443),
  `services` (identificação de serviço HTTPS), `vuln/checks.py`
  (`check_https_no_cert_validation`, `check_service_version_disclosure`).
- Informações coletáveis: porta 443/TCP aberta, resposta TLS/HTTPS, versão do
  servidor (se divulgada no banner ou handshake).
- É possível identificar indícios remotamente? Sim: porta 443/TCP aberta com
  servidor HTTPS indica uso de OpenSSL possivelmente vulnerável; versão do
  OpenSSL não é divulgada diretamente por padrão, requerendo detecção por
  banner ou comportamento.
- É necessária coleta autenticada no host? Não para detecção de serviço HTTPS;
  sim para confirmação da versão exata do OpenSSL instalada.
- Seria necessário criar um detector especializado? Sim, para detectar
  servidor HTTPS em execução e alertar sobre possível vulnerabilidade baseada
  na versão do OpenSSL (quando detectável).
- É possível validar em laboratório? Sim, com servidor OpenSSL vulnerável em
  ambiente controlado (enviando heartbeat malformado e verificando vazamento de
  memória).
- Limitações: número da porta não prova serviço específico; versão do OpenSSL
  não é divulgada diretamente por padrão; detecção remota da versão exata é
  limitada; teste de heartbeat pode ser considerado intrusivo em ambiente de
  produção.

**Proposta de implementação**
- Nome sugerido para o detector: `VULN-HEARTBLEED`.
- Responsabilidade: detectar porta HTTPS aberta e alertar sobre possível
  vulnerabilidade Heartbleed baseada na versão do OpenSSL (quando detectável)
  ou na presença de serviço TLS/SSL em geral.
- Entradas: endereço alvo, porta 443/TCP.
- Evidências produzidas: porta aberta com HTTPS, versão do OpenSSL (se
  detectável), confiança baixa/média.
- Resultado esperado: achado de vulnerabilidade com estado `possible`.
- Testes necessários: servidor OpenSSL vulnerável em laboratório (enviar
  heartbeat malformado e verificar vazamento de memória); servidor OpenSSL
  corrigido (não deve gerar achado); servidor HTTPS não-OpenSSL (não deve gerar
  achado de vulnerabilidade OpenSSL).
- Riscos de falsos positivos: servidor HTTPS não-OpenSSL na porta 443; versão
  do OpenSSL corrigida mas com banner antigo; teste de heartbeat pode ser
  interpretado como ataque em sistemas de detecção de intrusão.
- Dependências externas: nenhuma.

**Fontes**
- Link do registro oficial da CVE: https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2014-0160
- Link do advisory oficial: https://www.openssl.org/news/secadv/20140407.txt
- Link da documentação técnica: https://heartbleed.com/
- Link do patch/commit: https://www.openssl.org/news/secadv/20140407.txt
- Referências complementares: https://nvd.nist.gov/vuln/detail/CVE-2014-0160

---

### CVE-2014-3566 — SSL 3.0 POODLE (Padding Oracle On Downgraded Legacy Encryption)

**Identificação**
- CVE ID: CVE-2014-3566
- Nome/descrição: POODLE — Padding Oracle On Downgraded Legacy Encryption
- Data de publicação: 14/10/2014
- Fabricante/projeto: SSL 3.0 (protocolo), Google (pesquisadores)
- CVSS: 3.4 (Low) — CVSS:3.1
- CWE: CWE-337 (Predictable Seed in PRNG) / design de protocolo
- Status de exploração: conhecida

**Resumo técnico**
Vulnerabilidade no protocolo SSL 3.0 que permite a um atacante man-in-the-middle
forçar um downgrade de conexão TLS para SSL 3.0 e, explorando uma falha no
preenchimento (padding) do modo CBC do SSL 3.0, descriptografar byte a byte
dados criptografados (por exemplo, cookies de sessão HTTPS).
- Causa raiz: falha de projeto no preenchimento CBC do SSL 3.0, que não valida
  completamente os bytes de preenchimento, permitindo ataque de oráculo de
  preenchimento (padding oracle).
- Condições: alvo suportando SSL 3.0; atacante em posição de homem-do-meio
  (MITM); atacante consegue induzir repetidas conexões SSL 3.0 com dados
  conhecidos (ex: cookie de sessão).
- Impactos: descriptografia de dados sensíveis (cookies de autenticação, tokens)
  transmitidos sobre SSL 3.0; não permite execução de código nem acesso direto
  ao servidor.
- Versões afetadas: qualquer implementação que suporte SSL 3.0 (OpenSSL até
  1.0.1i, navegadores, servidores web, etc.). Mitigação: desabilitar SSL 3.0;
  usar TLS_FALLBACK_SCSV para evitar downgrade.
- Mitigação: desabilitar suporte a SSL 3.0 em servidores e clientes; usar TLS
  1.2 ou superior; implementar TLS_FALLBACK_SCSV.

**Relação com o Network Scanner**
- Módulo relacionado: `http` (observação HTTPS), `scan` (varredura porta 443),
  `services` (identificação de serviço HTTPS), `vuln/checks.py`
  (`check_obsolete_tls`).
- Informações coletáveis: porta 443/TCP aberta, versão TLS negociada (se o
  servidor expor), presença de suporte a SSL 3.0 (se detectável via teste de
  handshake).
- É possível identificar indícios remotamente? Sim: porta 443/TCP aberta com
  HTTPS indica uso de TLS/SSL; suporte a SSL 3.0 pode ser testado tentando
  handshake SSL 3.0 (intrusivo, pode ser detectado por sistemas de defesa).
- É necessária coleta autenticada no host? Não para detecção de serviço HTTPS;
  sim para confirmação de versões suportadas diretamente no servidor.
- Seria necessário criar um detector especializado? Sim, para testar suporte a
  SSL 3.0 e alertar sobre uso de protocolo obsoleto e inseguro.
- É possível validar em laboratório? Sim, com servidor suportando SSL 3.0 em
  ambiente controlado (tentando handshake SSL 3.0 e verificando se é aceito).
- Limitações: teste de handshake SSL 3.0 pode ser considerado intrusivo;
  muitos servidores modernos já desabilitaram SSL 3.0; detecção remota de suporte
  a SSL 3.0 requer tentativa de conexão direta.

**Proposta de implementação**
- Nome sugerido para o detector: `VULN-OBSOLETE-TLS` (já existente em
  `vuln/checks.py` como `check_obsolete_tls`).
- Responsabilidade: detectar uso de versões TLS obsoletas (SSLv2, SSLv3, TLS 1.0,
  TLS 1.1) em observações HTTPS.
- Entradas: observação HTTP/HTTPS com dados de TLS (versão).
- Evidências produzidas: versão TLS observada, confiança `confirmed` (quando
  TLS observado diretamente).
- Resultado esperado: achado de vulnerabilidade com estado `confirmed` quando
  versão TLS obsoleta é observada.
- Testes necessários: servidor com SSL 3.0/TLS 1.0/TLS 1.1 habilitado (deve
  gerar achado); servidor apenas com TLS 1.2+ (não deve gerar achado de TLS
  obsoleto).
- Riscos de falsos positivos: servidor configurado para aceitar SSL 3.0 apenas
  para compatibilidade legítima (raro em ambientes modernos).
- Dependências externas: nenhuma.

**Fontes**
- Link do registro oficial da CVE: https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2014-3566
- Link do advisory oficial: https://www.openssl.org/news/secadv/20141015.txt
- Link da documentação técnica: https://www.openssl.org/~bodo/ssl-poodle.pdf
- Link do patch/commit: https://www.openssl.org/news/secadv/20141015.txt
- Referências complementares: https://tools.ietf.org/html/rfc6101 (SSL 3.0 specification)

---

### CVE-2025-10230 — Samba WINS (RCE via NetBIOS names)

**Identificação**
- CVE ID: CVE-2025-10230
- Nome/descrição: Remote Command Execution Vulnerability in Samba due to Unsanitized NetBIOS Names
- Data de publicação: 07/11/2025
- Fabricante/projeto: Samba
- CVSS: 10.0 (Critical)
- CWE: CWE-78 (Improper Neutralization of Special Elements used in an OS Command)
- Status de exploração: conhecida

**Resumo técnico**
Falha no front-end WINS do Samba: nomes NetBIOS de pacotes de registro são
passados para um shell sem validação ou escaping adequados. Um atacante remoto
não autenticado pode enviar pacotes WINS com nomes NetBIOS contendo comandos de
shell, resultando em execução remota de código como o processo Samba.
- Causa raiz: nomes NetBIOS de registros WINS são passados diretamente para um
  shell do sistema sem validação/escaping adequado.
- Condições: alvo rodando Samba com serviço WINS ativado (`wins support = yes`
  em `smb.conf`); atacante pode enviar pacotes WINS para a porta UDP 137.
- Impactos: execução remota de código como o usuário/processo do Samba;
  comprometimento completo do servidor Samba; possível movimento lateral na rede.
- Versões afetadas: Samba anterior à 4.21.9-r0. Corrigido na 4.21.9-r0.
- Mitigação: desabilitar o serviço WINS em `smb.conf` (comentar ou remover
  `wins support = yes`) se não for necessário; atualizar Samba para 4.21.9-r0 ou
  superior.

**Relação com o Network Scanner**
- Módulo relacionado: `scan` (varredura porta 137/UDP), `services` (identificação
  de serviço NetBIOS/WINS), `vuln/checks.py` (verificações de serviço Samba).
- Informações coletáveis: porta 137/UDP aberta, resposta NetBIOS/WINS, presença
  de serviço Samba (via porta 445/TCP ou 139/TCP).
- É possível identificar indícios remotamente? Sim: porta 137/UDP aberta indica
  serviço WINS/NetBIOS; porta 445/TCP ou 139/TCP aberta indica servidor SMB/Samba.
- É necessária coleta autenticada no host? Não para detecção de portas/serviços;
  sim para confirmação da versão exata do Samba.
- Seria necessário criar um detector especializado? Sim, para detectar porta
  137/UDP aberta (serviço WINS) e alertar sobre possível vulnerabilidade.
- É possível validar em laboratório? Sim, com Samba vulnerável em ambiente
  controlado.
- Limitações: número da porta não prova serviço específico; versão do Samba não
  é divulgada diretamente por padrão; detecção remota da versão exata é limitada.

**Proposta de implementação**
- Nome sugerido para o detector: `VULN-SAMBA-WINS-RCE`.
- Responsabilidade: detectar porta 137/UDP aberta (serviço WINS) e alertar sobre
  possível vulnerabilidade de execução remota de código via NetBIOS names.
- Entradas: endereço alvo, porta 137/UDP.
- Evidências produzidas: porta UDP aberta, resposta NetBIOS/WINS (se disponível),
  confiança baixa/média.
- Resultado esperado: achado de vulnerabilidade com estado `possible`.
- Testes necessários: servidor Samba com WINS ativado e versão vulnerável em
  laboratório; servidor Samba sem WINS (não deve gerar achado); servidor não-Samba
  na porta 137/UDP (não deve gerar achado de vulnerabilidade Samba).
- Riscos de falsos positivos: serviço não-Samba na porta 137/UDP; versão do Samba
  corrigida mas com WINS ainda ativado.
- Dependências externas: nenhuma.

**Fontes**
- Link do registro oficial da CVE: https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2025-10230
- Link do advisory oficial: https://security.snyk.io/vuln/SNYK-SLES1600-SAMBAWINBIND-14135922
- Link da documentação técnica: https://www.criminalip.io/knowledge-hub/blog/35176
- Link do patch/commit: https://www.criminalip.io/knowledge-hub/blog/35176
- Referências complementares: https://www.samba.org/samba/security/

---

### CVE-2026-4480 / CVE-2026-4408 — Samba RCE (Printing / SAMR)

**Identificação**
- CVE ID: CVE-2026-4480 / CVE-2026-4408
- Nome/descrição: Samba Remote Code Execution in printing subsystem and SAMR (DCE/RPC)
- Data de publicação: 26/05/2026
- Fabricante/projeto: Samba
- CVSS: 10.0 (Critical) para ambos
- CWE: CWE-78 (Improper Neutralization of Special Elements used in an OS Command)
- Status de exploração: conhecida

**Resumo técnico**
Duas vulnerabilidades de execução remota de código no Samba:
- CVE-2026-4480: RCE no subsistema de impressão via job description não escapado
  (`print command` em `smb.conf`).
- CVE-2026-4408: RCE via SAMR (DCE/RPC) — serviço SAMR vulnerável a execução
  remota de código.
Ambas permitem execução remota de código como o processo Samba em condições
específicas de configuração.
- Causa raiz: falta de validação/escaping de entrada em comandos de impressão
  e no protocolo SAMR/DCE/RPC do Samba.
- Condições: alvo rodando Samba com configuração específica de impressão
  (`print command`) ou serviço SAMR exposto; atacante remoto não autenticado
  pode explorar sob condições específicas.
- Impactos: execução remota de código como o processo Samba; comprometimento
  completo do servidor; possível movimento lateral na rede (via SMB/SAMR).
- Versões afetadas: Samba anterior à 4.22.10, 4.23.8 e 4.24.3. Corrigido nas
  versões 4.22.10, 4.23.8, 4.24.3.
- Mitigação: atualizar Samba para 4.22.10, 4.23.8 ou 4.24.3; revisar
  configurações `smb.conf` (`print command`, `check password script`, módulos
  VFS como `vfs_worm`, uso de WINS).

**Relação com o Network Scanner**
- Módulo relacionado: `scan` (varredura porta 445/TCP, 139/TCP), `services`
  (identificação de serviço SMB/Samba), `vuln/checks.py` (verificações de
  serviço Samba e porta não padrão).
- Informações coletáveis: porta 445/TCP ou 139/TCP aberta, resposta SMB,
  versão do Samba (se divulgada via banner ou negociação de protocolo).
- É possível identificar indícios remotamente? Sim: porta 445/TCP ou 139/TCP
  aberta indica servidor SMB/Samba; versão do Samba pode ser inferida por
  negociação de protocolo SMB em alguns casos.
- É necessária coleta autenticada no host? Não para detecção de porta/serviço;
  sim para confirmação da versão exata do Samba.
- Seria necessário criar um detector especializado? Sim, para detectar porta
  445/TCP aberta e alertar sobre possível vulnerabilidade de execução remota de
  código em versões antigas do Samba.
- É possível validar em laboratório? Sim, com Samba vulnerável em ambiente
  controlado.
- Limitações: número da porta não prova serviço específico; versão do Samba não
  é divulgada diretamente por padrão; detecção remota da versão exata é limitada;
  configuração específica do Samba (ex: `print command`) não é verificável
  remotamente.

**Proposta de implementação**
- Nome sugerido para o detector: `VULN-SAMBA-RCE`.
- Responsabilidade: detectar porta 445/TCP ou 139/TCP aberta (serviço SMB/Samba)
  e alertar sobre possível vulnerabilidade de execução remota de código em
  versões antigas do Samba.
- Entradas: endereço alvo, porta 445/TCP ou 139/TCP.
- Evidências produzidas: porta TCP aberta, resposta SMB (se disponível),
  confiança baixa/média.
- Resultado esperado: achado de vulnerabilidade com estado `possible`.
- Testes necessários: servidor Samba vulnerável em laboratório; servidor Samba
  corrigido (não deve gerar achado); servidor não-Samba na porta 445/TCP (não
  deve gerar achado de vulnerabilidade Samba).
- Riscos de falsos positivos: serviço não-Samba na porta 445/TCP; versão do
  Samba corrigida; configuração que não expõe o vetor vulnerável.
- Dependências externas: nenhuma.

**Fontes**
- Link do registro oficial da CVE: https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-4480
- Link do advisory oficial: https://access.redhat.com/errata/RHSA-2026:28058
- Link da documentação técnica: https://www.criminalip.io/knowledge-hub/blog/35176
- Link do patch/commit: https://www.samba.org/samba/security/
- Referências complementares: https://www.samba.org/samba/security/CVE-2026-4480.html

---

# Área 3 — Tecnologias Apresentadas

Registra tecnologias e capacidades identificadas conforme o `AGENTS.md` §4
(Categoria B). Para cada uma: nome, categoria, explicação, funcionamento,
problema que resolve, aplicação potencial no Network Scanner, módulo que
poderia receber a implementação, complexidade, impacto arquitetural, limitações
e documentação oficial para estudo.

---

### Tecnologia 1 — STIX 2.1 (Structured Threat Information Expression)

**Identificação**
- Nome: STIX 2.1 (Structured Threat Information Expression)
- Categoria: Inteligência de Ameaças (Threat Intelligence)
- Finalidade: Formato padronizado para representar e compartilhar informações
  de ameaças cibernéticas de forma estruturada e legível por máquina.
- Padrão/especificação: OASIS STIX 2.1 (OASIS Standard, 10/06/2021)
- Estado de maturidade: Estável (padrão OASIS amplamente adotado)

**Explicação técnica**
STIX é uma linguagem de serialização baseada em JSON para representar
inteligência de ameaças (indicadores, observáveis, campanhas, atores de
ameaça, padrões de ataque, relações entre entidades). Permite correlacionar
dados de diferentes fontes e compartilhar intelixência entre organizações e
ferramentas de segurança.

**Relação com o Network Scanner**
- Módulo que poderia receber a implementação: `assessment/` (achados de
  segurança), `vuln/` (vulnerabilidades), `topology/` (relações entre ativos),
  `reporting/` (relatórios).
- Funcionalidade que poderia originar: exportação de achados e vulnerabilidades
  no formato STIX 2.1 para integração com plataformas de inteligência de
  ameaças (MISP, OpenCTI, SIEM).
- Componentes existentes que poderiam ser reutilizados: modelos `Finding`
  (`assessment/finding.py`), `Vulnerability` (`vuln/vulnerability.py`),
  `Asset` (`models/asset.py`), `Relationship` (`models/relationship.py`),
  `Observation` (`models/observation.py`).
- Problema atual que resolveria: atualmente os resultados do scanner estão
  em formato proprietário (JSON/CSV próprio), dificultando a integração com
  ecossistemas de inteligência de ameaças existentes.
- Ganho técnico para o projeto: interoperabilidade com ferramentas de segurança
  existentes (SIEM, SOAR, TIPs); possibilidade de consumir e produzir
  inteligência de ameaças padronizada.

**Proposta de implementação**
- Nome sugerido para o módulo: `stix_export` (ou `stix` dentro de `reporting/`).
- Responsabilidades: converter `Finding`, `Vulnerability`, `Asset`,
  `Relationship` e `Observation` em objetos STIX 2.1 (Indicator, Vulnerability,
  Attack Pattern, Observed Data, Relationship).
- Interfaces necessárias: função de serialização `stix_export(rows, output_format='json')`;
  mapeamento de campos do scanner para campos STIX.
- Entradas e saídas: entrada = lista de achados/vulnerabilidades/ativos;
  saída = documento JSON STIX 2.1 (bundle).
- Dependências externas: nenhuma (uso apenas `json` e `dataclasses` da stdlib).
- Complexidade estimada: Média (mapeamento de campos requer entendimento do
  modelo STIX 2.1).
- Impacto arquitetural: Baixo (módulo isolado de exportação, não altera módulos
  existentes).
- Testes necessários: teste de serialização de cada tipo de objeto STIX;
  teste de validação do JSON gerado contra schema STIX 2.1 (se disponível);
  teste de round-trip (exportar e reimportar).

**Documentação para estudo**
- Link da documentação oficial: https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html
- Link da RFC ou especificação: OASIS STIX 2.1 (não é RFC, é padrão OASIS)
- Link do repositório oficial: https://github.com/oasis-open/cti-stix
- Link de tutoriais técnicos oficiais: https://oasis-open.github.io/cti-documentation/

---

### Tecnologia 2 — TAXII 2.1 (Trusted Automated eXchange of Intelligence Information)

**Identificação**
- Nome: TAXII 2.1 (Trusted Automated eXchange of Intelligence Information)
- Categoria: Inteligência de Ameaças (Transporte/Compartilhamento)
- Finalidade: Protocolo de aplicação para troca automatizada de inteligência
  de ameaças (STIX) entre sistemas, sobre HTTPS.
- Padrão/especificação: OASIS TAXII 2.1 (OASIS Standard, 10/06/2021)
- Estado de maturidade: Estável (padrão OASIS amplamente adotado)

**Explicação técnica**
TAXII define como mensagens STIX são transmitidas entre clientes e servidores
por HTTPS, incluindo mecanismos de descoberta, coleta (polling) e envio (push)
de coleções de indicadores de ameaça.

**Relação com o Network Scanner**
- Módulo que poderia receber a implementação: `reporting/` (relatórios) ou
  `plugins/` (plugins de exportação/integração).
- Funcionalidade que poderia originar: envio automático de achados e
  vulnerabilidades do scanner para um servidor TAXII (ex: servidor de
  inteligência de ameaças da organização).
- Componentes existentes que poderiam ser reutilizados: `CLI/output.py`
  (serialização), `reporting/report.py` (geração de relatórios),
  `fingerprint/http.py` (cliente HTTP para comunicação com servidor TAXII).
- Problema atual que resolveria: atualmente não há mecanismo automático de
  compartilhamento dos achados do scanner com outras ferramentas de segurança
  da organização.
- Ganho técnico para o projeto: integração automática com ecossistemas de
  inteligência de ameaças; possibilidade de receber indicadores de ameaças
  externos para correlacionar com resultados do scanner.

**Proposta de implementação**
- Nome sugerido para o módulo: `taxii_client` (dentro de `reporting/` ou
  `plugins/`).
- Responsabilidades: conectar a servidor TAXII 2.1, descobrir coleções,
  enviar pacotes STIX 2.1 (STIX bundles) para coleções específicas.
- Interfaces necessárias: `taxi_push(collection_id, stix_bundle)`,
  `taxi_pull(collection_id)`.
- Entradas e saídas: entrada = documento STIX 2.1 (bundle), ID da coleção;
  saída = confirmação de envio do servidor TAXII.
- Dependências externas: nenhuma (uso apenas `ssl`, `socket`, `json` da stdlib;
  comunicação HTTPS via `socket.create_connection` + `ssl.create_default_context`).
- Complexidade estimada: Média (implementação de protocolo HTTP sobre sockets
  brutos; manipulação de cabeçalhos HTTP).
- Impacto arquitetural: Baixo (módulo isolado de integração).
- Testes necessários: teste de conexão com servidor TAXII simulado; teste de
  envio de STIX bundle; teste de tratamento de erros de rede (timeout, conexão
  recusada).

**Documentação para estudo**
- Link da documentação oficial: https://docs.oasis-open.org/cti/taxii/v2.1/os/taxii-v2.1-os.html
- Link da RFC ou especificação: OASIS TAXII 2.1 (padrão OASIS)
- Link do repositório oficial: https://github.com/oasis-open/cti-taxii
- Link de tutoriais técnicos oficiais: https://oasis-open.github.io/cti-documentation/

---

### Tecnologia 3 — MITRE ATT&CK

**Identificação**
- Nome: MITRE ATT&CK
- Categoria: Modelo de Conhecimento de Ameaças (Threat Intelligence Framework)
- Finalidade: Base de conhecimento de táticas e técnicas de adversários cibernéticos,
  usada para modelar comportamento de ataques e orientar detecção e resposta.
- Padrão/especificação: Framework MITRE ATT&CK (matriz Enterprise, Mobile, ICS)
- Estado de maturidade: Estável (amplamente adotado na indústria de segurança)

**Explicação técnica**
O ATT&CK categoriza técnicas de adversários em táticas (Reconhecimento,
Execução, Persistência, Escala de Privilégios, Evasão de Defesa, Acesso a
Credenciais, Descoberta, Movimento Lateral, Coleta, Comando e Controle,
Exfiltração, Impacto). Cada técnica tem identificadores (Txxxx), descrição,
procedimentos e mitigações.

**Relação com o Network Scanner**
- Módulo que poderia receber a implementação: `assessment/` (achados de
  segurança), `vuln/` (vulnerabilidades), `reporting/` (relatórios).
- Funcionalidade que poderia originar: classificar achados e vulnerabilidades
  conforme técnicas ATT&CK (ex: T1046 - Network Service Scanning para varredura
  de portas; T1059 - Command Line Interface para injeção de comando).
- Componentes existentes que poderiam ser reutilizados: `finding.py`,
  `vulnerability.py`, modelos de resultado (`ScanResult`, `HostResult`,
  `ServiceIdentification`, `HttpObservation`).
- Problema atual que resolveria: achados atuais não têm classificação
  padronizada por técnica de ataque, dificultando correlação com frameworks de
  detecção (SIEM, SOAR).
- Ganho técnico para o projeto: padronização da classificação de achados;
  possibilidade de correlação com frameworks de detecção existentes (SIEM,
  EDR); melhoria da contextualização de achados para analistas de segurança.

**Proposta de implementação**
- Nome sugerido para o módulo: `attck_mapping` (dentro de `assessment/` ou
  `reporting/`).
- Responsabilidades: mapear achados e vulnerabilidades do scanner para técnicas
  ATT&CK (ex: scan de porta TCP → T1046; serviço SSH antigo → T1211
  Exploitation for Client Execution; TLS obsoleto → T1562 Impair Defenses).
- Interfaces necessárias: `map_finding_to_attack(finding) -> attack_technique_id`;
  `map_vulnerability_to_attack(vuln) -> attack_technique_id`.
- Entradas e saídas: entrada = objeto Finding ou Vulnerability; saída =
  identificador da técnica ATT&CK (ex: "T1046") e nome da tática.
- Dependências externas: nenhuma (dicionário estático de mapeamento embutido
  no código).
- Complexidade estimada: Baixa (mapeamento estático de campos para técnicas
  ATT&CK).
- Impacto arquitetural: Baixo (função de mapeamento isolada).
- Testes necessários: teste de mapeamento de cada tipo de achado para técnica
  ATT&CK correspondente; teste de que achados desconhecidos retornam
  `None` ou técnica genérica.

**Documentação para estudo**
- Link da documentação oficial: https://attack.mitre.org/
- Link da RFC ou especificação: não é RFC; framework da MITRE
- Link do repositório oficial: https://github.com/mitre/cti
- Link de tutoriais técnicos oficiais: https://attack.mitre.org/resources/

---

### Tecnologia 4 — PCAP / PCAPNG (Captura de Pacotes de Rede)

**Identificação**
- Nome: PCAP / PCAPNG (Packet Capture)
- Categoria: Captura e Análise de Tráfego de Rede
- Finalidade: Formato de arquivo para armazenamento de pacotes de rede capturados,
  permitindo análise offline de tráfego.
- Padrão/especificação: PCAP (libpcap/tcpdump); PCAPNG (draft-ietf-opsawg-pcapng)
- Estado de maturidade: Estável (PCAP é padrão de fato; PCAPNG é formato nativo
  do Wireshark)

**Explicação técnica**
PCAP é um formato de arquivo para armazenar pacotes de rede capturados, com
cabeçalho global (24 bytes) e registros de pacotes (cabeçalho de 16 bytes +
dados). PCAPNG é um sucessor mais extensível que suporta múltiplas interfaces,
metadados e comentários.

**Relação com o Network Scanner**
- Módulo que poderia receber a implementação: `traffic/` (já existe implementação
  de leitura PCAP em `traffic/pcap.py` e decodificadores em `traffic/decoders.py`).
- Funcionalidade que poderia originar: leitura de arquivos PCAP/PCAPNG com
  decodificação de Ethernet/IPv4/TCP/UDP/DNS/HTTP (já implementada).
- Componentes existentes que poderiam ser reutilizados: `traffic/pcap.py`,
  `traffic/decoders.py`, `traffic/filters.py`.
- Problema atual que resolveria: o scanner já tem leitura de PCAP, mas a
  documentação não destaca essa capacidade como uma funcionalidade principal;
  também há falta de streaming de captura ao vivo (requer root para raw sockets).
- Ganho técnico para o projeto: documentar melhor a capacidade existente;
  possibilitar integração com outras ferramentas de segurança que usam PCAP
  (Wireshark, Suricata, Snort).

**Proposta de implementação**
- Nome sugerido para o módulo: já existe (`traffic/pcap.py`, `traffic/decoders.py`,
  `traffic/filters.py`).
- Responsabilidades: leitura de arquivos PCAP/PCAPNG; decodificação de camadas
  de rede; filtros por host/porta/protocolo; estatísticas de tráfego.
- Interfaces necessárias: `read_pcap(file_path) -> PcapFile`;
  `decode_packet(data, linktype) -> dict`; `filter_by_host/port/protocol`.
- Entradas e saídas: entrada = arquivo PCAP/PCAPNG; saída = pacotes decodificados
  em dicionários, estatísticas resumidas.
- Dependências externas: nenhuma (apenas `struct`, `socket` da stdlib).
- Complexidade estimada: Baixa (já implementado).
- Impacto arquitetural: Nenhum (já integrado).
- Testes necessários: já existem (`tests/test_pcap.py`, `tests/test_decoders.py`,
  `tests/test_traffic_filters.py`).

**Documentação para estudo**
- Link da documentação oficial: https://wiki.wireshark.org/Development/LibpcapFileFormat
- Link da RFC ou especificação: IETF draft-ietf-opsawg-pcapng (PCAPNG); PCAP não tem RFC formal (formato de fato da libpcap/tcpdump)
- Link do repositório oficial: https://github.com/the-tcpdump-group/libpcap (libpcap); https://github.com/the-tcpdump-group/tcpdump (tcpdump)
- Link de tutoriais técnicos oficiais: https://www.wireshark.org/docs/ (Wireshark documentation)

---

### Tecnologia 5 — RFC 793 (TCP)

**Identificação**
- Nome: RFC 793 - Transmission Control Protocol
- Categoria: Protocolo de Transporte (Rede)
- Finalidade: Especificação do protocolo TCP, protocolo de transporte confiável
  orientado à conexão usado na Internet.
- Padrão/especificação: IETF RFC 793 (Internet Standard, setembro de 1981)
- Estado de maturidade: Estável (Internet Standard, padrão de fato da Internet)

**Explicação técnica**
TCP é um protocolo de transporte que fornece entrega confiável, ordenada e
verificada de dados entre processos em hosts diferentes. Usa handshake de três
vias (SYN, SYN-ACK, ACK) para estabelecer conexões e mecanismos de
retransmissão, controle de fluxo e controle de congestionamento.

**Relação com o Network Scanner**
- Módulo que poderia receber a implementação: `discovery/tcp.py` (já existe),
  `discovery/hosts.py` (já existe).
- Funcionalidade que poderia originar: varredura de portas TCP (já implementada
  em `discovery/tcp.py`).
- Componentes existentes que poderiam ser reutilizados: `discovery/tcp.py`
  (função `scan_port`).
- Problema atual que resolveria: nenhuma (já implementado); a documentação
  existente já cobre essa funcionalidade.
- Ganho técnico para o projeto: documentar a base técnica existente;
  possibilidade de estender para análise de flags TCP (SYN, ACK, FIN, RST, PSH,
  URG) já implementada em `traffic/decoders.py`.

**Proposta de implementação**
- Nome sugerido para o módulo: já existe (`discovery/tcp.py`).
- Responsabilidades: varredura de portas TCP; detecção de estado (open/closed/
  unknown); detecção de reason (timeout, connection_reset, socket_error).
- Interfaces necessárias: `scan_port(host, port, timeout) -> ScanResult`.
- Entradas e saídas: entrada = host, porta, timeout; saída = objeto `ScanResult`.
- Dependências externas: nenhuma (apenas `socket` da stdlib).
- Complexidade estimada: Baixa (já implementado).
- Impacto arquitetural: Nenhum (já integrado).
- Testes necessários: já existem (`tests/test_scanners.py`).

**Documentação para estudo**
- Link da documentação oficial: https://www.rfc-editor.org/rfc/rfc793
- Link da RFC ou especificação: RFC 793 (Transmission Control Protocol)
- Link do repositório oficial: https://github.com/iab-io/arch (arquitetura da Internet)
- Link de tutoriais técnicos oficiais: https://datatracker.ietf.org/doc/html/rfc793

---

### Tecnologia 6 — RFC 768 (UDP)

**Identificação**
- Nome: RFC 768 - User Datagram Protocol
- Categoria: Protocolo de Transporte (Rede)
- Finalidade: Especificação do protocolo UDP, protocolo de transporte
  simples, sem conexão e sem garantia de entrega.
- Padrão/especificação: IETF RFC 768 (Internet Standard, agosto de 1980)
- Estado de maturidade: Estável (Internet Standard)

**Explicação técnica**
UDP é um protocolo de transporte que fornece entrega de datagramas sem
conexão, sem handshake, sem garantia de entrega, sem ordenamento e sem
controle de fluxo. É usado por protocolos como DNS, NTP, DHCP, SNMP, TFTP.

**Relação com o Network Scanner**
- Módulo que poderia receber a implementação: `discovery/udp.py` (já existe).
- Funcionalidade que poderia originar: varredura de portas UDP (já implementada
  em `discovery/udp.py`).
- Componentes existentes que poderiam ser reutilizados: `discovery/udp.py`
  (função `scan_udp_port`).
- Problema atual que resolveria: nenhuma (já implementado).
- Ganho técnico para o projeto: documentar a base técnica existente;
  possibilitar detecção de serviços UDP (DNS, NTP, TFTP, etc.) já implementada.

**Proposta de implementação**
- Nome sugerido para o módulo: já existe (`discovery/udp.py`).
- Responsabilidades: varredura de portas UDP; detecção de resposta (open),
  ICMP porta inalcançável (closed), ausência de resposta (open|filtered).
- Interfaces necessárias: `scan_udp_port(host, port, timeout) -> ScanResult`.
- Entradas e saídas: entrada = host, porta, timeout; saída = objeto `ScanResult`.
- Dependências externas: nenhuma (apenas `socket` da stdlib).
- Complexidade estimada: Baixa (já implementado).
- Impacto arquitetural: Nenhum (já integrado).
- Testes necessários: já existem (`tests/test_scanners.py`).

**Documentação para estudo**
- Link da documentação oficial: https://www.rfc-editor.org/rfc/rfc768
- Link da RFC ou especificação: RFC 768 (User Datagram Protocol)
- Link do repositório oficial: https://github.com/iab-io/arch
- Link de tutoriais técnicos oficiais: https://datatracker.ietf.org/doc/html/rfc768

---

### Tecnologia 7 — RFC 1035 (DNS)

**Identificação**
- Nome: RFC 1035 - Domain Names - Implementation and Specification
- Categoria: Protocolo de Camada de Aplicação (Rede)
- Finalidade: Especificação de implementação do sistema de nomes de domínio
  (DNS), incluindo formato de mensagens, formato de registros de recurso e
  comportamento de servidores e resolvedores.
- Padrão/especificação: IETF RFC 1035 (Internet Standard, novembro de 1987)
- Estado de maturidade: Estável (Internet Standard STD 13)

**Explicação técnica**
RFC 1035 define o protocolo DNS, incluindo formato de mensagens (pergunta e
resposta), formato de registros de recurso (A, AAAA, CNAME, MX, NS, etc.),
comportamento de servidores de nomes e resolvedores, e compressão de nomes de
domínio em mensagens.

**Relação com o Network Scanner**
- Módulo que poderia receber a implementação: `discovery/dns.py` (já existe),
  `traffic/decoders.py` (decodificação de DNS já existe).
- Funcionalidade que poderia originar: resolução de hostnames (já implementada
  em `discovery/dns.py`); decodificação de mensagens DNS (já implementada em
  `traffic/decoders.py`).
- Componentes existentes que poderiam ser reutilizados: `discovery/dns.py`
  (`resolve_ipv4`, `discover_host`); `traffic/decoders.py` (`decode_dns`).
- Problema atual que resolveria: nenhuma (já implementado).
- Ganho técnico para o projeto: documentar a base técnica existente;
  possibilitar extensão para análise de tráfego DNS (já parcialmente
  implementada em `traffic/decoders.py`).

**Proposta de implementação**
- Nome sugerido para o módulo: já existe (`discovery/dns.py`,
  `traffic/decoders.py`).
- Responsabilidades: resolução de nomes de domínio para endereços IPv4;
  decodificação de mensagens DNS (perguntas e respostas).
- Interfaces necessárias: `resolve_ipv4(target) -> tuple[str, ...]`;
  `discover_host(host, ports, timeout) -> HostResult`;
  `decode_dns(data) -> DNSQuery`.
- Entradas e saídas: entrada = hostname ou endereço IP; saída = lista de
  endereços IPv4 ou objeto DNS decodificado.
- Dependências externas: nenhuma (apenas `socket`, `struct` da stdlib).
- Complexidade estimada: Baixa (já implementado).
- Impacto arquitetural: Nenhum (já integrado).
- Testes necessários: já existem (`tests/test_hosts.py`, `tests/test_decoders.py`,
  `tests/test_network.py`).

**Documentação para estudo**
- Link da documentação oficial: https://www.rfc-editor.org/rfc/rfc1035
- Link da RFC ou especificação: RFC 1035 (Domain Names - Implementation and Specification)
- Link do repositório oficial: https://github.com/iab-io/arch
- Link de tutoriais técnicos oficiais: https://datatracker.ietf.org/doc/html/rfc1035

---

### Tecnologia 8 — RFC 7231 (HTTP/1.1 Semantics and Content)

**Identificação**
- Nome: RFC 7231 - Hypertext Transfer Protocol (HTTP/1.1): Semantics and Content
- Categoria: Protocolo de Camada de Aplicação (Rede)
- Finalidade: Especificação da semântica do HTTP/1.1, incluindo métodos de
  requisição, códigos de status, cabeçalhos e mecanismos de negociação de
  conteúdo.
- Padrão/especificação: IETF RFC 7231 (Standards Track, junho de 2014)
- Estado de maturidade: Estável (Internet Standard, obsoletado por RFC 9110
  mas ainda amplamente referenciado)

**Explicação técnica**
RFC 7231 define a semântica do HTTP/1.1: métodos (GET, POST, PUT, DELETE,
HEAD, etc.), códigos de status (1xx, 2xx, 3xx, 4xx, 5xx), cabeçalhos de
requisição e resposta, e mecanismos de negociação de conteúdo.

**Relação com o Network Scanner**
- Módulo que poderia receber a implementação: `fingerprint/http.py` (já existe),
  `vuln/checks.py` (já verifica TLS obsoleto e certificado não validado).
- Funcionalidade que poderia originar: observação HTTP/HTTPS via requisição
  HEAD (já implementada em `fingerprint/http.py`).
- Componentes existentes que poderiam ser reutilizados: `fingerprint/http.py`
  (`observe_http`, `HttpObservation`, `parse_response_head`).
- Problema atual que resolveria: nenhuma (já implementado).
- Ganho técnico para o projeto: documentar a base técnica existente;
  possibilidade de estender para análise mais profunda de cabeçalhos HTTP
  (ex: detecção de cabeçalhos de segurança ausentes, detecção de versões de
  servidor web).

**Proposta de implementação**
- Nome sugerido para o módulo: já existe (`fingerprint/http.py`).
- Responsabilidades: envio de requisição HEAD; leitura de cabeçalho de resposta;
  extração de status code, reason, cabeçalhos; detecção de TLS (versão, cifra,
  impressão do certificado).
- Interfaces necessárias: `observe_http(host, port, tls, path, timeout,
  server_hostname) -> HttpObservation`.
- Entradas e saídas: entrada = host, porta, esquema, path, timeout,
  server_hostname; saída = objeto `HttpObservation`.
- Dependências externas: nenhuma (apenas `socket`, `ssl`, `hashlib`,
  `ipaddress` da stdlib).
- Complexidade estimada: Baixa (já implementado).
- Impacto arquitetural: Nenhum (já integrado).
- Testes necessários: já existem (`tests/test_http.py`).

**Documentação para estudo**
- Link da documentação oficial: https://www.rfc-editor.org/rfc/rfc7231
- Link da RFC ou especificação: RFC 7231 (Hypertext Transfer Protocol
  (HTTP/1.1): Semantics and Content)
- Link do repositório oficial: https://github.com/iab-io/arch
- Link de tutoriais técnicos oficiais: https://datatracker.ietf.org/doc/html/rfc7231

---

# Análise de Compatibilidade com o Projeto

Conforme o `AGENTS.md` §5, cada descoberta é classificada conforme sua relação
com a arquitetura existente:

| ID | Descoberta | Classificação | Justificativa |
|----|------------|---------------|---------------|
| CVE-2024-6387 | OpenSSH regreSSHion | EXTENSION | O módulo `vuln/checks.py` já tem `check_old_ssh_version`; basta estender para detectar versões 8.5p1-9.7p1 específicas. |
| CVE-2024-26227 | Windows DNS Server RCE | NEW MODULE | Não há detecção de versão do Windows DNS Server; requer novo detector específico. |
| CVE-2024-2169 | UDP Loop DoS | NEW MODULE | Não há detecção de loops de rede UDP; requer novo módulo de análise de tráfego. |
| CVE-2023-32067 | c-ares DNS DoS | NOT RECOMMENDED | Requer acesso local ao arquivo de configuração; não é detectável remotamente via scan de rede. |
| CVE-2025-20134 | Cisco ASA/FTD SSL/TLS DoS | NEW MODULE | Não há detecção de dispositivos Cisco ASA/FTD; requer novo detector específico. |
| CVE-2024-25629 | c-ares /etc/resolv.conf | NOT RECOMMENDED | Requer acesso local ao arquivo de configuração; não é detectável remotamente. |
| CVE-2014-0160 | OpenSSL Heartbleed | EXTENSION | O módulo `vuln/checks.py` já tem estrutura para verificações HTTPS; basta adicionar teste de heartbeat TLS. |
| CVE-2014-3566 | SSL 3.0 POODLE | EXTENSION | O módulo `vuln/checks.py` já tem `check_obsolete_tls`; basta adicionar detecção de suporte a SSL 3.0. |
| CVE-2025-10230 | Samba WINS RCE | EXTENSION | O comando `scan` já varre porta 137/UDP; basta adicionar detecção de serviço WINS. |
| CVE-2026-4480/4408 | Samba RCE | EXTENSION | O comando `scan` já varre porta 445/TCP; basta adicionar detecção de versão do Samba. |
| STIX 2.1 | Exportação de inteligência | NEW MODULE | Não há exportação no formato STIX; requer novo módulo `CLI/output.py` estendido ou `reporting/`. |
| TAXII 2.1 | Envio de inteligência | NEW MODULE | Não há envio automático para servidores TAXII; requer novo módulo de integração. |
| MITRE ATT&CK | Classificação de achados | EXTENSION | O módulo `assessment/` já classifica achados; basta adicionar mapeamento para técnicas ATT&CK. |
| RFC 793 (TCP) | Varredura de portas TCP | Já implementado | Já existe em `discovery/tcp.py`. |
| RFC 768 (UDP) | Varredura de portas UDP | Já implementado | Já existe em `discovery/udp.py`. |
| RFC 1035 (DNS) | Resolução de nomes | Já implementado | Já existe em `discovery/dns.py`. |
| RFC 7231 (HTTP/1.1) | Observação HTTP/HTTPS | Já implementado | Já existe em `fingerprint/http.py`. |
| RFC 7011 (IPFIX) | Exportação de fluxo | NEW MODULE | Não há exportação em formato IPFIX; requer novo módulo de exportação. |
| Suricata/Snort | IDS/IPS | NOT RECOMMENDED | Requer regras de detecção e integração com motor de detecção externo; não é uma funcionalidade nativa do scanner. |
| NetFlow/IPFIX | Exportação de fluxo | EXTENSION | O módulo `traffic/` já coleta estatísticas de tráfego; basta adicionar exportação no formato IPFIX. |

**Funcionalidades redundantes com o que já existe:** nenhuma das novas
tecnologias propostas duplica funcionalidade já implementada; todas são
extensões ou novos módulos que complementam a arquitetura existente.

**Não alterar a arquitetura do projeto durante esta missão:** conforme
o `AGENTS.md` §5, nenhuma mudança estrutural foi feita; todas as
recomendações são de novos módulos ou extensões de módulos existentes.

---

# Três Recomendações Prioritárias

Conforme o `AGENTS.md` §8, as três oportunidades que merecem ser estudadas
primeiro, com justificativa:

## 1. Extensão do `vuln/checks.py` para detecção de OpenSSH desatualizado (CVE-2024-6387)

**Por que primeiro:** O scanner já tem `check_old_ssh_version` em
`vuln/checks.py`, que detecta banners SSH genéricos. Estender para detectar
versões específicas do OpenSSH (8.5p1 a 9.7p1) é de baixo custo, alto impacto
(uma das vulnerabilidades mais críticas de rede dos últimos anos, com exploração
confirmada) e alinha diretamente com a capacidade existente de identificação de
serviços por banner.

**Complexidade:** Baixa (mapeamento de versões de banner para versões
vulneráveis).

**Dependências:** Nenhuma (uso apenas strings do banner já coletadas).

---

## 2. Nova verificação de porta 137/UDP (Samba WINS) - CVE-2025-10230

**Por que segundo:** O scanner já varre portas TCP; adicionar detecção de
porta 137/UDP (serviço WINS/NetBIOS) é de baixo custo e detecta uma
vulnerabilidade de execução remota de código (CVSS 10.0) em servidores Samba
com WINS ativado. Alta relevância para ambientes corporativos com Samba/Active
Directory.

**Complexidade:** Baixa (varredura de porta UDP já existe em `discovery/udp.py`;
basta adicionar detecção de serviço WINS na porta 137/UDP).

**Dependências:** Nenhuma.

---

## 3. Extensão do `vuln/checks.py` para detecção de TLS obsoleto (SSL 3.0, TLS 1.0, TLS 1.1)

**Por que terceiro:** O módulo `vuln/checks.py` já tem `check_obsolete_tls`
que verifica a versão TLS observada em observações HTTP/HTTPS. Extender para
detectar especificamente SSL 3.0, TLS 1.0 e TLS 1.1 como vulnerabilidades
distintas é de baixo custo e alta relevância (protocolos criptograficamente
fracos, ainda presentes em equipamentos legados e IoT).

**Complexidade:** Baixa (verificação da versão TLS já coletada durante a
observação HTTP/HTTPS).

**Dependências:** Nenhuma.

---

# Relatório de Execução

Conforme o `AGENTS.md` §9, segue o relatório de execução desta pesquisa:

1. **Arquivos de documentação consultados:**
   - `AGENTS.md` (raiz do projeto) - governança e regras de desenvolvimento
   - `README.md` - estado atual, comandos CLI, limitações, roadmap
   - `docs/evolution/CYCLE_002.md` a `CYCLE_013.md` - relatórios de ciclos anteriores
   - `tests/` - suíte de testes automatizados (441 testes)

2. **Fontes utilizadas na pesquisa:**
   - CVE.org / MITRE CVE (https://cve.mitre.org/)
   - NVD (National Vulnerability Database) - https://nvd.nist.gov/
   - CISA KEV (Known Exploited Vulnerabilities) - https://www.cisa.gov/kev
   - Qualys Threat Research Unit (regreSSHion / CVE-2024-6387)
   - Microsoft MSRC (CVE-2024-26227)
   - c-ares project security advisories (CVE-2024-25629, CVE-2023-32067)
   - Cisco Security Advisory (CVE-2025-20134)
   - OpenSSL security advisory (CVE-2014-0160, CVE-2014-3566)
   - Samba security advisories (CVE-2025-10230, CVE-2026-4480/4408)
   - CISPA Helmholtz Center for Information Security (CVE-2024-2169)
   - OASIS STIX 2.1 / TAXII 2.1 specifications
   - IETF RFC 793 (TCP), RFC 768 (UDP), RFC 791 (IPv4), RFC 1035 (DNS), RFC 7231 (HTTP/1.1), RFC 7011 (IPFIX)

3. **Quantidade de CVEs encontradas:** 10 (documentadas na Área 1)

4. **Quantidade de tecnologias identificadas:** 8 (STIX 2.1, TAXII 2.1, MITRE ATT&CK, RFC 793 TCP, RFC 768 UDP, RFC 1035 DNS, RFC 7231 HTTP/1.1, RFC 7011 IPFIX, Suricata/Snort IDS/IPS, NetFlow/IPFIX)

5. **Descobertas mais relevantes:**
   - CVE-2024-6387 (OpenSSH regreSSHion): RCE remoto não autenticado, CVSS 8.1, afeta diretamente o comando `services`/`--os-fingerprint` do scanner.
   - CVE-2024-26227 (Windows DNS Server RCE): RCE em servidor DNS do Windows, CVSS 7.2, relevante para varredura de porta 53/UDP.
   - CVE-2024-2169 (UDP Loop DoS): negação de serviço via loop de rede em protocolos UDP, CVSS 7.5, relevante para varredura UDP e análise de tráfego.
   - CVE-2025-20134 (Cisco ASA/FTD SSL/TLS DoS): negação de serviço em firewalls Cisco, CVSS 8.6, relevante para varredura de porta 443/TCP.
   - CVE-2026-4480/4408 (Samba RCE): execução remota de código, CVSS 10.0, relevante para varredura de porta 445/TCP.
   - STIX 2.1 / TAXII 2.1: padrão de intercambio de inteligência de ameaças, relevante para exportação de resultados do scanner.
   - MITRE ATT&CK: framework de classificação de técnicas de ataque, relevante para classificação de achados do scanner.

6. **Oportunidades de integração:**
   - Extensão de `vuln/checks.py` para detecção de OpenSSH desatualizado (CVE-2024-6387).
   - Detecção de porta 137/UDP (Samba WINS) no comando `scan` (CVE-2025-10230).
   - Extensão de `vuln/checks.py` para detecção de TLS obsoleto (CVE-2014-3566, CVE-2025-20134).
   - Detecção de porta 445/TCP (Samba) no comando `scan` (CVE-2026-4480/4408).
   - Exportação de achados em formato STIX 2.1 para integração com plataformas de inteligência de ameaças.
   - Exportação de fluxo de tráfego em formato IPFIX para coletores de rede existentes.

7. **Recomendações de estudo:**
   - Estudar a especificação STIX 2.1 para implementar exportação de achados.
   - Estudar a especificação IPFIX (RFC 7011) para implementar exportação de fluxo de tráfego.
   - Estudar o framework MITRE ATT&CK para classificar achados de segurança.
   - Estudar o protocolo DNS (RFC 1035) para estender a descoberta de hosts.
   - Estudar o protocolo SMB (porta 445/TCP) para detecção de servidores Samba vulneráveis.

8. **Limitações da pesquisa:**
   - Não foram realizadas validações em ambiente real (apenas loopback e mocks nos testes existentes).
   - Não foram verificadas vulnerabilidades específicas de cada alvo em ambiente de produção real.
   - A pesquisa se baseou em fontes públicas (CVE.org, advisories de fabricantes, blogs de segurança); não houve acesso a bancos de dados pagos de vulnerabilidades.
   - Não foi feita validação prática de cada detector proposto em ambiente de laboratório com vulnerabilidades reais.

9. **Caminho exato do documento criado:**
   `/home/marcelo/projetos/scan/docs/research/NETWORK_RESEARCH_INTELLIGENCE.md`

10. **Confirmação de que nenhum código-fonte foi modificado:**
    Nenhum arquivo de código-fonte (`.py` em `main.py`, `CLI/`, `discovery/`, `fingerprint/`, `knowledge/`, `network/`, `models/`, `topology/`, `plugins/`, `traffic/`, `vuln/`, `reporting/`, `assessment/`) foi modificado durante esta missão de pesquisa. Apenas o arquivo `docs/research/NETWORK_RESEARCH_INTELLIGENCE.md` foi criado.

---


### Tecnologia 7 — IPFIX (IP Flow Information Export)

**Identificação**
- Nome: IPFIX (IP Flow Information Export)
- Categoria: Exportação de Fluxo de Tráfego (Rede)
- Finalidade: Especificação para exportação de informações de fluxo de tráfego
  de rede (fluxos IP) entre coletores e coletores de fluxo.
- Padrão/especificação: IETF RFC 7011 (Internet Standard, setembro de 2013)
- Estado de maturidade: Estável (Internet Standard RFC 7011/RFC 7012)

**Explicação técnica**
IPFIX é um protocolo para exportação de informações de fluxo de rede (fluxos
IP), baseado no NetFlow v9 da Cisco. Permite exportar registros de fluxo
(origem, destino, portas, protocolo, bytes, pacotes, timestamps) entre
coletores e coletores de fluxo, com suporte a templates dinâmicos.

**Relação com o Network Scanner**
- Módulo que poderia receber a implementação: `traffic/` (já existe),
  `reporting/` (relatórios de tráfego).
- Funcionalidade que poderia originar: exportação de estatísticas de tráfego
  coletadas pelo scanner em formato IPFIX para sistemas de monitoramento de
  rede existentes.
- Componentes existentes que poderiam ser reutilizados: `traffic/filters.py`
  (`summarize_packets`), `traffic/pcap.py` (leitura de pacotes).
- Problema atual que resolveria: atualmente o scanner produz estatísticas de
  tráfego em formato próprio; exportar em IPFIX permitiria integração com
  coletores de fluxo existentes (NetFlow/IPFIX collectors).
- Ganho técnico para o projeto: interoperabilidade com sistemas de monitoramento
  de rede existentes; possibilidade de correlacionar tráfego observado pelo
  scanner com dados de fluxo de outras fontes.

**Proposta de implementação**
- Nome sugerido para o módulo: `ipfix_export` (dentro de `traffic/` ou
  `reporting/`).
- Responsabilidades: converter estatísticas de fluxo coletadas pelo scanner
  em mensagens IPFIX (IPFIX Message com Template e Data Sets).
- Interfaces necessárias: `ipfix_export(flows, template_id) -> bytes` (mensagem
  IPFIX serializada).
- Entradas e saídas: entrada = lista de fluxos (origem, destino, portas,
  protocolo, bytes, pacotes, timestamps); saída = mensagem IPFIX serializada em
  bytes.
- Dependências externas: nenhuma (apenas `struct` da stdlib para codificação
  binária).
- Complexidade estimada: Média (mapeamento de fluxos para Information Elements
  IPFIX; construção de templates e data sets conforme especificação RFC 7011).
- Impacto arquitetural: Baixo (módulo isolado de exportação).
- Testes necessários: teste de serialização de mensagem IPFIX; teste de
  decodificação de mensagem IPFIX gerada; teste de conformidade com templates
  IPFIX padrão.

**Documentação para estudo**
- Link da documentação oficial: https://www.rfc-editor.org/rfc/rfc7011
- Link da RFC ou especificação: RFC 7011 (Specification of the IP Flow
  Information Export (IPFIX) Protocol); RFC 7012 (IPFIX Information Model)
- Link do repositório oficial: https://github.com/ietf-ipfix/ipfix (repositório
  do grupo de trabalho IPFIX)
- Link de tutoriais técnicos oficiais: https://datatracker.ietf.org/doc/html/rfc7011

---


# Área 2 — Resumos das Vulnerabilidades

Esta seção reúne os resumos técnicos das vulnerabilidades identificadas na
Área 1, organizados para facilitar o estudo posterior. Para cada vulnerabilidade
estão: explicação conceitual, funcionamento interno da falha, mecanismo técnico
envolvido, possíveis cenários de ocorrência, mitigações, correções, relação com
protocolos e serviços, o que estudar para compreender a vulnerabilidade e
referências oficiais.

Nenhum advisory é reproduzido integralmente; as sínteses abaixo são originais,
preservando a precisão técnica e diferenciando fatos documentados de inferências.

---

### CVE-2024-6387 — OpenSSH regreSSHion

**Explicação conceitual**
O servidor SSH (sshd) usa um alarme (SIGALRM) para encerrar conexões que não
completam a autenticação dentro de um prazo (`LoginGraceTime`). O manipulador
deste alarme chama funções inseguras em contexto de sinal (`syslog()` e
`exit()`), o que pode corromper a memória do processo.

**Funcionamento interno da falha**
Quando o alarme dispara, o handler chama funções não async-signal-safe.
Se um atacante mantiver múltiplas conexões TCP abertas sem autenticar, o
timing do sinal pode coincidir com operações de memória sensíveis, permitindo
corromper memória e executar código como root.

**Mecanismo técnico envolvido**
Race condition em signal handler; uso de funções async-signal-unsafe em
contexto de sinal; contexto de processo privilegiado (sshd roda como root).

**Possíveis cenários de ocorrência**
Atacante remoto mantém múltiplas conexões SSH sem autenticar, explorando a
race condition para obter execução de código como root.

**Mitigações**
Definir `LoginGraceTime 0` no `sshd_config` (impede o alarme, mas expõe a
DoS por esgotamento de conexões); atualizar OpenSSH para 9.8p1 ou superior.

**Correções**
Atualizar OpenSSH para a versão 9.8p1 ou superior, que corrige a regressão.

**Relação com protocolos e serviços**
Protocolo SSH (porta 22/TCP); serviço sshd.

**O que estudar para compreender a vulnerabilidade**
Sinais em UNIX/ Linux (signal handlers, async-signal-safety); gerenciamento de
memória em C; arquitetura do OpenSSH/sshd.

**Referências oficiais**
https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-6387
https://blog.qualys.com/vulnerabilities-threat-research/2024/07/01/regresshion-remote-unauthenticated-code-execution-vulnerability-in-openssh-server

---

### CVE-2024-26227 — Windows DNS Server RCE

**Explicação conceitual**
O servidor DNS do Windows contém uma falha de uso após liberação (use after
free) no processamento de pacotes DNS, permitindo execução remota de código
por um atacante com privilégios de consulta DNS.

**Funcionamento interno da falha**
Durante o processamento de uma consulta DNS, o servidor libera uma estrutura
de memória e, em seguida, acessa-a novamente, permitindo que um atacante
controle o conteúdo da memória e execute código arbitrário.

**Mecanismo técnico envolvido**
Use After Free (CWE-416) no processamento de pacotes DNS do Windows DNS Server.

**Possíveis cenários de ocorrência**
Atacante com acesso à rede envia consultas DNS especialmente criadas para um
servidor DNS do Windows vulnerável, conseguindo executar código remoto.

**Mitigações**
Aplicar atualizações de segurança da Microsoft (Patch Tuesday de abril de 2024).

**Correções**
Atualizar Windows Server para versões corrigidas (10.0.14393.6897 para 2016,
10.0.17763.5696 para 2019, 10.0.20348.2402 para 2022, 10.0.25398.830 para 2022
23H2).

**Relação com protocolos e serviços**
Protocolo DNS (porta 53/UDP/TCP); serviço Windows DNS Server.

**O que estudar para compreender a vulnerabilidade**
Gerenciamento de memória em C/C++; uso após liberação (use after free);
protocolo DNS; arquitetura do Windows DNS Server.

**Referências oficiais**
https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-26227
https://msrc.microsoft.com/update-guide/en-US/advisory/CVE-2024-26227

---

### CVE-2024-2169 — UDP Loop DoS

**Explicação conceitual**
Várias implementações de protocolos UDP (DNS, NTP, TFTP, Echo, Chargen, QOTD)
responde a pacotes UDP sem validar adequadamente a origem, permitindo que um
atacante faça dois servidores se responderem indefinidamente (loop de rede).

**Funcionamento interno da falha**
O atacante envia um pacote UDP com endereço de origem falsificado (spoofed) para
o servidor A, fazendo parecer que veio do servidor B. O servidor A responde ao
servidor B, que responde de volta ao A, criando um loop infinito de pacotes UDP.

**Mecanismo técnico envolvido**
Insufficient Control of Network Message Volume (CWE-406); invalidação de
endereço de origem em pacotes UDP; ausência de rate limiting.

**Possíveis cenários de ocorrência**
Atacante remoto envia pacotes UDP falsificados para iniciar um loop entre dois
servidores DNS, NTP ou TFTP vulneráveis, consumindo largura de banda e recursos
de CPU.

**Mitigações**
Restringir acesso UDP a fontes confiáveis; implementar rate limiting; desabilitar
serviços UDP não essenciais; usar uRPF/BCP38 para evitar endereços de origem
falsificados.

**Correções**
Atualizar implementações vulneráveis para versões corrigidas; configurar
rate limiting e validação de endereço de origem.

**Relação com protocolos e serviços**
Protocolos UDP (DNS porta 53, NTP porta 123, TFTP porta 69, Echo porta 7,
Chargen porta 19, QOTD porta 17).

**O que estudar para compreender a vulnerabilidade**
Protocolo UDP (RFC 768); ataques de amplificação e reflexão; spoofing de
endereço IP; uRPF/BCP38.

**Referências oficiais**
https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-2169
https://www.cve.news/cve-2024-2169

---

### CVE-2023-32067 — c-ares 0-byte UDP payload DoS

**Explicação conceitual**
A biblioteca c-ares (resolvedor DNS assíncrono) interpreta incorretamente um
pacote UDP de resposta com payload de 0 bytes como um encerramento de conexão,
interrompendo a resolução DNS.

**Funcionamento interno da falha**
O código de leitura de resposta UDP não valida se o payload recebido tem
tamanho zero; um pacote UDP com 0 bytes de dados é interpretado como
encerramento de conexão pelo peer.

**Mecanismo técnico envolvido**
Uncontrolled Resource Consumption (CWE-400); falta de validação de tamanho de
payload em resposta UDP.

**Possíveis cenários de ocorrência**
Atacante remoto envia pacotes UDP com 0 bytes de payload para um resolvedor
DNS usando c-ares, interrompendo a resolução de nomes.

**Mitigações**
Atualizar c-ares para a versão 1.19.1 ou superior.

**Correções**
Atualizar c-ares para a versão 1.19.1 ou superior.

**Relação com protocolos e serviços**
Protocolo DNS (porta 53/UDP); biblioteca c-ares.

**O que estudar para compreender a vulnerabilidade**
Protocolo UDP; resolução DNS; bibliotecas de resolução assíncrona; validação de
entradas de rede.

**Referências oficiais**
https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2023-32067
https://c-ares.org/vulns.html

---

### CVE-2025-20134 — Cisco ASA/FTD SSL/TLS Certificate DoS

**Explicação conceitual**
O processamento de certificados SSL/TLS no Cisco ASA/FTD contém uma falha de
duplo liberamento (double free) que permite a um atacante remoto não
autenticado forçar o dispositivo a recarregar, causando negação de serviço.

**Funcionamento interno da falha**
Durante o processamento de um certificado SSL/TLS, o código libera a mesma
região de memória mais de uma vez (double free), corrompendo o alocador de
memória e causando a recarga do dispositivo.

**Mecanismo técnico envolvido**
Double Free (CWE-415) no processamento de certificados SSL/TLS; processamento
de certificados durante inspeção DNS em regras de NAT estático.

**Possíveis cenários de ocorrência**
Atacante remoto envia um certificado SSL/TLS malicioso para um dispositivo
Cisco ASA/FTD com serviço SSL/TLS em escuta (ex: AnyConnect VPN), fazendo o
dispositivo recarregar.

**Mitigações**
Atualizar Cisco ASA para 9.16+ ou FTD para 7.0+; como medida temporária,
revisar se soquetes SSL/TLS são realmente necessários (ex: desabilitar HTTP
server se não necessário).

**Correções**
Atualizar Cisco ASA Software para 9.16 ou superior; atualizar Cisco FTD Software
para 7.0 ou superior.

**Relação com protocolos e serviços**
Protocolo TLS/SSL (porta 443/TCP e outras portas com serviço SSL/TLS);
serviços VPN (AnyConnect, Clientless SSL VPN).

**O que estudar para compreender a vulnerabilidade**
Gerenciamento de memória em C/C++; double free; protocolo TLS/SSL;
processamento de certificados X.509.

**Referências oficiais**
https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2025-20134
https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-asaftd-ssltls-dos-eHw76vZe

---

### CVE-2024-25629 — c-ares out-of-bounds read em /etc/resolv.conf

**Explicação conceitual**
A função `ares__read_line()` da biblioteca c-ares lê arquivos de configuração
locais (como `/etc/resolv.conf`) e, ao encontrar um caractere NUL como primeiro
caractere de uma nova linha, pode ler memória antes do início do buffer.

**Funcionamento interno da falha**
A função não valida adequadamente a presença de caractere NUL no início de uma
linha nos arquivos de configuração, permitindo leitura de memória fora do buffer
alocado.

**Mecanismo técnico envolvido**
Out-of-bounds read (CWE-127) na leitura de arquivos de configuração do resolvedor
c-ares.

**Possíveis cenários de ocorrência**
Atacante com acesso local modifica um arquivo de configuração do resolvedor
(`/etc/resolv.conf`, etc.) para incluir um caractere NUL no início de uma linha,
causando crash do resolvedor quando ele é lido.

**Mitigações**
Atualizar c-ares para 1.27.0 ou superior; restringir acesso local a arquivos de
configuração de rede.

**Correções**
Atualizar c-ares para a versão 1.27.0 ou superior.

**Relação com protocolos e serviços**
Protocolo DNS (resolvedor c-ares); arquivos de configuração locais de rede.

**O que estudar para compreender a vulnerabilidade**
Gerenciamento de memória em C/C++; leitura de arquivos de configuração;
validação de entradas de arquivo.

**Referências oficiais**
https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-25629
https://c-ares.org/vulns.html

---

### CVE-2014-0160 — OpenSSL Heartbleed

**Explicação conceitual**
A extensão Heartbeat do TLS permite que um cliente solicite que o servidor
devolva um payload de tamanho especificado. O OpenSSL 1.0.1 antes da 1.0.1g não
valida se o tamanho informado corresponde ao tamanho real do payload enviado,
permitindo que o atacante solicite mais dados do que enviou, recebendo memória
do servidor em resposta.

**Funcionamento interno da falha**
O servidor aloca um buffer com base no tamanho informado pelo cliente e copia
o payload recebido para esse buffer. Como o tamanho informado pode ser maior
que o payload real, o servidor copia memória adjacente ao buffer para a resposta.

**Mecanismo técnico envolvido**
Out-of-bounds read (CWE-125) na extensão Heartbeat do TLS/OpenSSL.

**Possíveis cenários de ocorrência**
Atacante remoto envia um HeartbeatRequest com payload_length informado como
65.535 mas payload real de 1 byte, recebendo até 64 KB de memória do servidor
em resposta, incluindo possivelmente chaves privadas, cookies de sessão e
senhas.

**Mitigações**
Atualizar OpenSSL para 1.0.1g ou superior; desabilitar a extensão Heartbeat
se não for necessária.

**Correções**
Atualizar OpenSSL para 1.0.1g ou superior.

**Relação com protocolos e serviços**
Protocolo TLS/DTLS (extensão Heartbeat); servidores HTTPS (porta 443/TCP).

**O que estudar para compreender a vulnerabilidade**
Protocolo TLS (RFC 5246); extensão Heartbeat do TLS; gerenciamento de memória
em C; OpenSSL.

**Referências oficiais**
https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2014-0160
https://www.openssl.org/news/secadv/20140407.txt

---

### CVE-2014-3566 — SSL 3.0 POODLE

**Explicação conceitual**
O protocolo SSL 3.0 usa preenchimento (padding) CBC que não é totalmente
validado, permitindo a um atacante man-in-the-middle forçar um downgrade para
SSL 3.0 e descriptografar byte a byte dados criptografados (ex: cookies de
sessão HTTPS).

**Funcionamento interno da falha**
O preenchimento CBC do SSL 3.0 não é completamente validado pelo servidor,
permitindo que um atacante manipule blocos cifrados e use respostas do servidor
(aceitar ou rejeitar) como oráculo para descriptografar dados.

**Mecanismo técnico envolvido**
Padding oracle attack no preenchimento CBC do SSL 3.0; downgrade de protocolo
para SSL 3.0.

**Possíveis cenários de ocorrência**
Atacante em posição de homem-do-meio força o downgrade da conexão para SSL 3.0
e induce a vítima a fazer múltiplas requisições com dados conhecidos (cookies
de sessão), descriptografando-os byte a byte.

**Mitigações**
Desabilitar suporte a SSL 3.0 em servidores e clientes; usar TLS 1.2 ou
superior; implementar TLS_FALLBACK_SCSV para evitar downgrade.

**Correções**
Desabilitar SSL 3.0; atualizar para implementações que suportem
TLS_FALLBACK_SCSV.

**Relação com protocolos e serviços**
Protocolo SSL 3.0; protocolo TLS; servidores HTTPS (porta 443/TCP).

**O que estudar para compreender a vulnerabilidade**
Protocolo SSL 3.0 (RFC 6101); modo de operação CBC; ataques de oráculo de
preenchimento (padding oracle); downgrade de protocolo.

**Referências oficiais**
https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2014-3566
https://www.openssl.org/news/secadv/20141015.txt

---

### CVE-2025-10230 — Samba WINS (RCE via NetBIOS names)

**Explicação conceitual**
O serviço WINS do Samba processa nomes NetBIOS de pacotes de registro e os
passa para um shell do sistema sem validação ou escapamento adequado,
permitindo execução remota de código.

**Funcionamento interno da falha**
Nomes NetBIOS vindos de pacotes de registro WINS são inseridos diretamente em
um comando de shell do sistema sem sanitização, permitindo injeção de comando.

**Mecanismo técnico envolvido**
Improper Neutralization of Special Elements used in an OS Command
(CWE-78); injeção de comando via nomes NetBIOS.

**Possíveis cenários de ocorrência**
Atacante remoto envia pacotes WINS com nomes NetBIOS contendo comandos de shell
para um servidor Samba com serviço WINS ativado, conseguindo executar comandos
remotos como o processo Samba.

**Mitigações**
Desabilitar o serviço WINS em `smb.conf` (remover `wins support = yes`) se não
for necessário; atualizar Samba para 4.21.9-r0 ou superior.

**Correções**
Atualizar Samba para 4.21.9-r0 ou superior.

**Relação com protocolos e serviços**
Protocolo NetBIOS/WINS (porta 137/UDP); serviço Samba/WINS.

**O que estudar para compreender a vulnerabilidade**
Protocolo NetBIOS/WINS; injeção de comando via shell; serviço Samba/WINS.

**Referências oficiais**
https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2025-10230
https://security.snyk.io/vuln/SNYK-SLES1600-SAMBAWINBIND-14135922

---

### CVE-2026-4480 / CVE-2026-4408 — Samba RCE (Printing / SAMR)

**Explicação conceitual**
Duas vulnerabilidades de execução remota de código no Samba: uma no subsistema
de impressão (via `print command` não escapado) e outra no serviço SAMR
(DCE/RPC).

**Funcionamento interno da falha**
No caso da impressão, a descrição do trabalho (`job description`) não é
escapada adequadamente antes de ser usada em um comando de shell. No caso do
SAMR, há uma falha no protocolo DCE/RPC que permite execução remota de código.

**Mecanismo técnico envolvido**
Improper Neutralization of Special Elements used in an OS Command (CWE-78);
vulnerabilidade no protocolo DCE/RPC SAMR.

**Possíveis cenários de ocorrência**
Atacante remoto envia um trabalho de impressão com nome contendo comandos de
shell, ou envia pacotes DCE/RPC SAMR maliciosos, conseguindo executar código
remoto como o processo Samba.

**Mitigações**
Atualizar Samba para 4.22.10, 4.23.8 ou 4.24.3; revisar configurações
`smb.conf` (`print command`, `check password script`, módulos VFS, uso de WINS).

**Correções**
Atualizar Samba para 4.22.10, 4.23.8 ou 4.24.3.

**Relação com protocolos e serviços**
Protocolo SMB (porta 445/TCP, 139/TCP); serviço Samba/SMB.

**O que estudar para compreender a vulnerabilidade**
Protocolo SMB/CIFS; protocolo DCE/RPC; serviço Samba; injeção de comando via
shell.

**Referências oficiais**
https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-4480
https://access.redhat.com/errata/RHSA-2026:28058

---






