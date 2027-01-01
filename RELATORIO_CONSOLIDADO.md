# Network Scanner — Relatório Consolidado

**Projeto:** Network Scanner  
**Linguagem:** Python 3.10+ (stdlib apenas, sem dependências externas)  
**Tipo:** CLI de reconhecimento, análise de tráfego e avaliação de segurança de redes  
**Repositório:** `/home/marcelo/projetos/scan`  
**Branch atual:** `evolution/cycle-007` (@ `fac1b8f`)  
**`main`:** `06e63aa` (merge dos ciclos 002–007 aguarda decisão humana)  
**Data do relatório:** 01/12/2026  
**Suíte de testes:** 318 testes OK (`python3 -m unittest discover -s tests`)

---

## 1. Visão Geral

O Network Scanner é uma ferramenta CLI experimental desenvolvida em Python, usando
apenas a biblioteca padrão. Seu objetivo é consolidar em uma única aplicação
funcionalidades que normalmente exigem ferramentas especializadas (Nmap, Ncat,
Wireshark, tcpdump, ferramentas de avaliação de vulnerabilidades, ferramentas de
diagnóstico de rede).

### Princípios fundamentais (AGENTS.md)

- Modularidade, separação de responsabilidades, reutilização de componentes
- Evidências em vez de suposições; comportamento determinístico
- Segurança desde a arquitetura; testabilidade; extensibilidade
- Documentação fiel à implementação
- IA é infraestrutura de desenvolvimento, não dependência do produto
- CLI-only; nenhuma dependência de LLM em tempo de execução

---

## 2. Estrutura de Arquivos

```
CLI/
    parser.py       argumentos e validação de target/opções
    output.py       serialização de resultados em JSON e CSV
    banner.py       branding ASCII (azul em terminal, sem ANSI em pipe)
    __init__.py

main.py             coordena scan, comunicação e apresentação

discovery/
    dns.py          resolução do target para IPv4
    hosts.py        descoberta de hosts IPv4 por alcançabilidade TCP
    result.py       formato compartilhado ScanResult
    tcp.py          probe TCP
    udp.py          probe UDP

fingerprint/
    OS.py           modelos de avaliação e evidências de SO (OSFingerprint)
    os_fingerprint.py coletor passivo de fingerprint de SO (assess_os)
    service.py      identificação de serviços por banner TCP
    http.py         observação de resposta HTTP/HTTPS por HEAD

knowledge/
    api.py          download e validação do CSV IANA
    database.py     schema SQLite e perfis iniciais
    repository.py   consultas, edição de perfis, substituição transacional
    models.py       modelo de entrada da base
    profiles.json   perfis locais de portas

network/
    client.py       sessões TCP/UDP cliente
    server.py       listeners TCP/UDP
    session.py      envio/recebimento de bytes e ciclo de vida do socket
    interactive.py  ponte de stdin/stdout com selector
    errors.py       erros da camada de comunicação

tests/              11 módulos de teste, 318 testes (unittest)
```

Documentos (não commitados, em `docs/`):
- `docs/evolution/CYCLE_002.md` … `CYCLE_007.md` — relatório de cada ciclo
- `docs/evolution/VALIDATION_CYCLE_*.md` — validações independentes
- `docs/evolution/SECURITY_REVIEW_CYCLE_*.md` — revisões de segurança
- `docs/audit/` — auditorias e relatórios de correção
- `AGENTS.md` — governança e fluxo obrigatório de desenvolvimento (não commitado)

---

## 3. Funcionalidades Implementadas

### 3.1 Comando `scan` — varredura de portas TCP/UDP

- Alvo: IPv4 ou hostname (não CIDR, não URL)
- Porta única (`-p/--port`) ou perfil local de portas (`--profile`)
- Protocolos: TCP e UDP (`-m/--mode`)
- Estados: `open`, `closed`, `open|filtered`, `unknown`
- Motivo (`reason`): `timeout`, `connection_reset`, `socket_error`
- Detalhe (`detail`): classe/mensagem da exceção original
- Concorrência: até 128 workers (padrão 10)
- Timeout: configurável (padrão 1 s)
- Saída: uma linha por IP/porta, ordem determinística de submissão
- `--format json|csv` disponível
- `--os-fingerprint` disponível (avaliação de SO por endereço resolvido)
- EMFILE/ENFILE re-levantados como condição local do scanner

### 3.2 Comando `discover` — descoberta de hosts IPv4

- Alvo: IPv4, hostname ou bloco CIDR (até 1024 endereços)
- Portas usadas como sinal de alcançabilidade (padrão `22,80,443`; até 32)
- Timeout por probe: 1 s padrão, máximo 300 s
- Concorrência: 1–128 (padrão 10)
- Estados: `up` (resposta em pelo menos uma porta), `unresponsive`
- `up` = conexão aceita (`open`) ou recusada (`closed (RST)`)
- `unresponsive` = nenhuma porta respondeu nem recusou (não prova host inativo)
- ICMP, ARP e SYN scan não são usados
- Com `-v`, hosts `unresponsive` também são exibidos
- `--format json|csv` inclui também hosts `unresponsive`

### 3.3 Comando `services` — identificação de serviços TCP

- Alvo: IPv4 ou hostname (não CIDR, não URL)
- Portas TCP (até 32; padrão `22,80,443`)
- Timeout: 2 s padrão, máximo 30 s
- Concorrência: 1–128 (padrão 10)
- Método: conexão TCP, leitura do banner inicial (passivo, nenhuma requisição de aplicação)
- Estados: `identified`, `unidentified`, `unreachable`
- Confiança: `high` (marcador específico: SSH, TLS, RFB, AMQP) ou `medium` (saudação: SMTP, FTP, IMAP, POP3, MySQL)
- Evidência: primeira linha do banner, truncada em 120 caracteres, leitura máxima 4096 bytes
- Limitações exibidas com `-v`
- O número da porta NÃO é usado como prova de serviço
- `--format json|csv` disponível

### 3.4 Comando `http` — observação HTTP/HTTPS

- Alvo: IPv4 ou hostname (não CIDR, não URL)
- Esquema explícito: `--scheme http|https` (padrão `http`; a porta nunca infere o esquema)
- Portas: até 32 (padrão 80 para http, 443 para https)
- Path: até 2048 caracteres ASCII imprimíveis sem espaços (percent-encode para espaços)
- Timeout: 5 s padrão, máximo 30 s
- Concorrência: 1–128 (padrão 10)
- Método: uma requisição `HEAD`, leitura apenas do cabeçalho da resposta (máx. 64 KiB, 64 cabeçalhos)
- Não segue redirecionamentos; não lê corpo
- TLS: cadeia de certificados NÃO validada (`CERT_NONE`, `check_hostname=False`)
- Registra versão TLS, cifra e impressão SHA-256 do certificado como observação
- SNI por hostname; IPv4 literal não vira SNI
- Estados: `observed`, `unreachable`, `error`
- Saída HTTPS traz `[cert not validated]` mesmo sem `-v`
- Linha TLS verbosa: `tls (observed, not validated): …`
- `--format json|csv` disponível

### 3.5 Comando `--os-fingerprint` — avaliação de SO

- Disponível apenas com `scan` (text-only; não suporta `--format json|csv`)
- Uma conexão TCP por endereço resolvido (porta do scan ou 80 por padrão)
- Lê apenas o banner espontâneo do servidor (nada é enviado)
- Estados: `unknown`, `possible`, `probable`
- Confiança entre 0 e 1 (máximo `probable` ≈ 0.5–0.6; nunca `identified`)
- Banners de serviço comum (HTTP, SMTP, FTP, IMAP, POP3) não geram hint de SO
- Sem pacotes brutos, sem privilégios de root
- Não coleta TTL, window size, opções TCP, MSS, window scale, timestamps, campos IP
- Resultado nunca é certeza de SO

### 3.6 Comandos de comunicação (rede)

- `connect HOST PORT` — cliente TCP interativo
- `listen PORT` — listener TCP (uma conexão por vez)
- `udp-connect HOST PORT` — cliente UDP
- `udp-listen PORT` — listener UDP (datagramas sequenciais)
- Timeout de conexão e recepção configuráveis
- `--source-address` e `--source-port` para endpoint local
- Listeners vinculam `127.0.0.1` por padrão (apenas localhost)
- Ponte stdin/stdout binária sem modificar payload
- Status e banner vão para stderr; stdout disponível para bytes recebidos

### 3.7 Comando `profiles` — administração de perfis de portas

- `list`, `show`, `create`, `add`, `remove`, `delete`
- Perfis embutidos (`default`, `web`, `database`, `mail`): editáveis, não deletáveis
- Perfis criados pelo usuário: deletáveis
- Nomes: letras, dígitos, `_`, `-`, até 64 caracteres
- Alterações valem apenas para a base local SQLite (`~/.network-scanner/knowledge.sqlite3`)
- `knowledge/profiles.json` permanece intacto
- Persistência entre aberturas do banco

### 3.8 Comando `knowledge` — consulta de registros de serviço/porta

- `lookup PORTA PROTOCOLO` (tcp/udp)
- Consulta apenas a base local SQLite (sem acesso à internet)
- Registros da IANA = atribuição, não prova de serviço ativo
- Caracteres de controle escapados na saída

### 3.9 `--update-knowledge`

- Atualiza registros de serviço/porta a partir do CSV oficial da IANA
- Valida todo o CSV antes de substituir as linhas numa transação SQLite
- Falhas preservam os registros anteriores
- Acesso externo apenas nesta ação explícita
- Text-only (`--format text` obrigatório)

### 3.10 Saída estruturada (`--format`)

- Comandos: `scan`, `discover`, `services`, `http`
- Formatos: `text` (padrão), `json`, `csv`
- JSON: array único, tipos nativos (números, `null`, listas, Unicode), indentado
- CSV: cabeçalho + linhas, valores aninhados achatados em uma célula
- Escape de fórmula CSV: células iniciadas com `=`, `+`, `-`, `@`, TAB, CR recebem apóstrofo `'` inicial
- stdout contém apenas o documento; banner, resumos e erros vão para stderr
- `--os-fingerprint` e `--update-knowledge` exigem `--format text`

---

## 4. Modelos de Dados

| Modelo | Arquivo | Estados / Campos principais |
|---|---|---|
| `ScanResult` | `discovery/result.py` | `open`, `closed`, `open|filtered`, `unknown`; `reason`, `detail`, `target` |
| `HostResult` | `discovery/hosts.py` | `up`, `unresponsive`; `port`, `evidence` |
| `ServiceIdentification` | `fingerprint/service.py` | `identified`, `unidentified`, `unreachable`; `service`, `confidence` (`high`/`medium`), `evidence`, `limitations` |
| `HttpObservation` | `fingerprint/http.py` | `observed`, `unreachable`, `error`; `status_code`, `reason`, `headers`, `tls`, `evidence`, `limitations` |
| `TlsObservation` | `fingerprint/http.py` | `version`, `cipher`, `certificate_sha256` |
| `OSFingerprint` | `fingerprint/OS.py` | `identified`, `probable`, `possible`, `unknown`; `family`, `name`, `confidence` (0–1), `evidence` |

Todos os modelos validam entradas em `__post_init__` e rejeitam valores inválidos com `ValueError`.

---

## 5. Limites Operacionais

| Parâmetro | Valor | Comando(s) |
|---|---|---|
| Endereços por descoberta | 1024 | `discover` |
| Portas por descoberta | 32 | `discover` |
| Portas por serviços | 32 | `services` |
| Portas por HTTP | 32 | `http` |
| Timeout descoberta | 300 s | `discover` |
| Timeout serviços | 30 s | `services` |
| Timeout HTTP | 30 s | `http` |
| Timeout scan | configurável | `scan` |
| Concorrência | 1–128 (padrão 10) | todos |
| Leitura de banner (serviços) | 4096 bytes | `services` |
| Preview de banner | 120 caracteres | `services` |
| Leitura HTTP | 64 KiB | `http` |
| Cabeçalhos HTTP | 64 | `http` |
| Path HTTP | 2048 caracteres | `http` |
| Nome de perfil | 64 caracteres | `profiles` |
| Timeout TLS/SO | 30 s | `http`, `--os-fingerprint` |

---

## 6. Limitações Conhecidas

1. **Sem topologia lógica** nem relações de comunicação entre dispositivos.
2. **Sem verificações de segurança** nem relatórios de vulnerabilidade.
3. **Sem scan de portas sobre bloco CIDR** (apenas alvo único resolvido para um ou mais IPs).
4. **IPv4 apenas**; IPv6 não suportado.
5. **Sem ICMP/ARP/SYN scan**; descoberta usa TCP connect apenas.
6. **Firewall-dropped probes** aparecem como `unresponsive` (não distinguem host inativo de firewall).
7. **`--os-fingerprint`**: nenhuma certeza de SO; máximo `probable`; sem TTL/window size/opções TCP.
8. **`http`**: não segue redirecionamentos, não lê corpo, não valida cadeia de certificados, não inspeciona conteúdo.
9. **`services`**: banner passivo apenas; protocolos que exigem cliente falar primeiro aparecem como `unidentified`.
10. **Saída estruturada**: documento único ao final (sem streaming), sem schema versionado, CSV achata aninhamento.
11. **`--os-fingerprint` e `--update-knowledge`**: text-only (não suportam `--format json|csv`).
12. **UDP**: ausência de resposta é comum; `open|filtered` não confirma estado da porta.
13. **Registros IANA**: atribuição de serviço ≠ prova de serviço ativo na porta.
14. **`NETWORK_SCANNER_DB_PATH`**: política de confinamento não restrita a `~/.network-scanner/`/XDG (VAL-006, decisão humana pendente).

---

## 7. Segurança

### Controles implementados (ciclos 001–007)

- Validação de alvos IPv4/hostname e portas (1–65535)
- Timeouts em todas as operações de rede
- Concorrência limitada (1–128 workers)
- EMFILE/ENFILE re-levantados como condição local do scanner (não mascarados como estado do alvo)
- Escape de caracteres de controle na saída terminal (`_safe_terminal_text`)
- Escape de fórmulas CSV (prefixo `'` para células iniciadas com `= + - @ TAB CR`)
- TLS sem validação de cadeia, explícito como limitação (`[cert not validated]`)
- Sem dependências externas, sem `subprocess`, sem execução dinâmica
- Sem pacotes brutos (raw sockets); sem privilégios de root
- Banco SQLite criado com permissões `0o600`
- Validação de origem do redirect IANA (HTTPS, www.iana.org)
- Rollback transacional em atualização do banco
- Nenhuma escrita no banco durante scans (apenas leitura de rede)

### Achados de segurança nas revisões independentes

| Ciclo | ID | Severidade | Componente | Status |
|---|---|---|---|---|
| 005 | SEC5-001 | INFO | `main:_run_http` | Fechado: `[cert not validated]` mesmo sem `-v` |
| 005 | SEC5-002 | LOW | `CLI/parser.py` | Documentado: concorrência × timeout × FD |
| 005 | SEC5-003 | INFO | `main:_run_http` | Fechado: linha TLS diz `tls (observed, not validated)` |
| 006 | SEC6-001 | LOW | `main:_run_discovery` | Fechado: `_safe_terminal_text(outcome.evidence)` |
| 006 | SEC6-002 | INFO | `main:scan verbose` | Fechado: `_safe_terminal_text(result.detail)` |
| 006 | SEC6-003 | INFO | `main` (todos) | Documentado: acúmulo em memória, sem streaming |

### Residuais pendentes

- **VAL-006 / SEC-001:** `NETWORK_SCANNER_DB_PATH` não restrito a `~/.network-scanner/`/XDG — requer decisão humana.
- **SEC3-005:** scanners automatizados (bandit/semgrep/gitleaks/pip-audit) indisponíveis — requer verificação de ambiente humana.
- Nenhuma QA analista dedicada executada devido a falhas de infraestrutura anteriores (process debt).

---

## 8. Testes e Qualidade

- **318 testes OK** (`python3 -m unittest discover -s tests`)
- Nenhum teste depende da Internet (loopback + mocks apenas)
- Testes de unidade simulam sockets; testes de integração usam loopback (`127.0.0.1`)
- Nenhum teste existente removido ou enfraquecido em qualquer ciclo
- Compilação verificada com `python3 -m compileall -q` antes de cada execução
- Revisões independentes (QA validator + Security auditor) executadas para ciclos 005, 006, 007

### Cobertura por ciclo

| Ciclo | Funcionalidade | Testes | Status da validação |
|---|---|---|---|
| 002 | Descoberta de hosts + P3 fixes | 181 | PASSED |
| 003 | Perfis/registros + hardening + shared invariant | 206 | PASSED |
| 004 | Identificação de serviços + P3 fixes | 236 | PASSED, security aprovado com reservas |
| 005 | HTTP/HTTPS | 270 | PASSED, security aprovado com reservas |
| 006 | Saída estruturada JSON/CSV | 300 | PASSED, security aprovado com reservas |
| 007 | Fingerprint de SO | 318 | Em execução (revisão pendente) |

---

## 9. Documentos por Ciclo

| Ciclo | Commit | Funcionalidade | Branch |
|---|---|---|---|
| 001 | `229c111` | Correções de auditoria | `audit/fix-cycle-001` |
| 002 | `cff3b46` | Descoberta de hosts | `evolution/cycle-002` |
| 003 | `e5d6d2f` | Perfis/registros + hardening | `evolution/cycle-003` |
| 004 | `9945498` | Identificação de serviços | `evolution/cycle-004` |
| 005 | `cd93748` | HTTP/HTTPS + correções SEC5 | `evolution/cycle-005` |
| 006 | `ddba1b1` | Saída estruturada JSON/CSV | `evolution/cycle-006` |
| 007 | `fac1b8f` | Fingerprint de SO | `evolution/cycle-007` |

Cada ciclo possui:
- `CYCLE_XXX.md` — relatório de implementação
- `VALIDATION_CYCLE_XXX.md` — validação independente
- `SECURITY_REVIEW_CYCLE_XXX.md` — revisão de segurança

---

## 10. Decisões Pendentes (Aprovação Humana Necessária)

Conforme o `AGENTS.md` §17, mudanças estruturais e decisões de escopo requerem aprovação humana:

1. **VAL-006 / SEC-001 residual:** Confinamento de `NETWORK_SCANNER_DB_PATH` a `~/.network-scanner/`/XDG — não implementado sem decisão humana.
2. **Merge dos ciclos 002–007 para `main`:** `main` permanece em `06e63aa`; aguarda decisão humana.
3. **SEC3-005:** Execução de scanners automatizados (bandit/semgrep/gitleaks/pip-audit) — requer verificação de ambiente humana.
4. **QA analista dedicada:** Ainda não executada devido a falhas de infraestrutura anteriores.

---

## 11. Roadmap e Possíveis Evoluções

### Concluído (ciclos 002–007)

1. ✅ Descoberta de hosts IPv4 (`discover`)
2. ✅ Perfis/registros locais (`profiles`, `knowledge`)
3. ✅ Identificação de serviços por banner passivo (`services`)
4. ✅ Observações HTTP/HTTPS por `HEAD` (`http`)
5. ✅ Saída estruturada JSON/CSV (`--format`)
6. ✅ Fingerprint de SO passivo (`--os-fingerprint`)

### Próximos itens do roadmap (AGENTS.md §16 / README)

| Prioridade | Item | Descrição |
|---|---|---|
| 1 | **Topologia lógica e relações de comunicação** | Baseado em dados de `discover`, `services` e `--os-fingerprint`; identificar relações entre dispositivos |
| 2 | **Verificações de segurança** | Detecção de configurações inseguras, protocolos obsoletos, versões vulneráveis, interfaces administrativas expostas |
| 3 | **Relatórios** | Exportação de relatórios técnicos após consolidar a coleta |
| 4 | **Versionamento de schema** | Para JSON/CSV quando houver consumidores estáveis |

### Evoluções futuras mencionadas no AGENTS.md

- Fase 3: Sistema de scripts/plugins (inspirado em NSE) com categorias: discovery, audit, vuln, auth_audit, protocol, forensics, intrusive
- Fase 4: Análise de tráfego (captura de pacotes, PCAP/PCAPNG, decodificação de protocolos)
- Fase 5: Avaliação de vulnerabilidades (câmeras IP, servidores, equipamentos de rede, SMB, SSH, TLS)
- Fase 6: Inteligência e relatórios (inventário de ativos, correlação, topologia lógica, relatórios técnicos)

---

## 12. Fluxo de Desenvolvimento Obrigatório (AGENTS.md §4)

Toda funcionalidade segue esta sequência:

1. Análise do requisito
2. Investigação do código existente
3. Planejamento técnico
4. Identificação dos módulos afetados
5. Implementação
6. Criação/atualização de testes
7. Execução dos testes
8. Revisão de segurança
9. Revisão arquitetural
10. Atualização da documentação
11. Verificação final de compatibilidade

### Regras de alteração (§4.2)

- Não sobrescrever arquivos sem inspecionar conteúdo
- Não remover funcionalidades existentes sem justificativa
- Não alterar interfaces públicas desnecessariamente
- Não introduzir dependências sem avaliar alternativas
- Não duplicar lógica existente
- Não deixar código experimental abandonado
- Não usar implementações fictícias
- Não esconder erros com tratamento genérico
- Não remover testes para ocultar falhas
- Não desativar verificações de segurança

---

## 13. Próximos Passos Recomendados

1. **Revisão independente do EVO-007** (funcional e segurança) — ainda não executada.
2. **Topologia lógica e relações de comunicação** — próximo item do roadmap.
3. **Verificações de segurança e relatórios** — após consolidar a coleta.
4. **Resolver decisões pendentes** — VAL-006 (DB path), merge para `main`, SEC3-005 (scanners), QA analista.
5. **Considerar sistema de scripts/plugins** — Fase 3 do AGENTS.md.

---

## 14. Execução Rápida

```bash
# Suíte completa de testes
python3 -m unittest discover -s tests

# Varredura de porta TCP
python3 main.py 127.0.0.1 -p 443 --timeout 2

# Descoberta de hosts
python3 main.py discover 192.0.2.0/24 --ports 443 --timeout 1

# Identificação de serviços
python3 main.py services 127.0.0.1 --ports 22,80,443 --timeout 2 -v

# Observação HTTP
python3 main.py http 127.0.0.1 --scheme http --ports 8080 --path /status -v

# Avaliação de SO
python3 main.py 127.0.0.1 --port 22 --timeout 2 --os-fingerprint

# Saída estruturada
python3 main.py 127.0.0.1 -p 443 --format json
python3 main.py discover 192.0.2.0/24 --ports 443 --format csv > hosts.csv

# Atualizar registros IANA
python3 main.py --update-knowledge
```

**Aviso:** Use somente em hosts e redes para os quais você tenha autorização explícita.
