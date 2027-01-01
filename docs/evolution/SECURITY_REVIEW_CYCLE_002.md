# Security Review — EVO-002 (Host Discovery) · Ciclo 002

**Projeto:** Network Scanner
**Repositório:** `/home/marcelo/projetos/scan`
**Branch auditada:** `evolution/cycle-002` (HEAD `258a63c`)
**Base do incremento:** `229c111` · commits do incremento: `829c5cc` (packaging), `258a63c` (host discovery)
**Main:** `06e63aa66cdbe8968de9527ddbe1b40497769ca9` — intacta (verificado: `git rev-parse main` = `06e63aa`; `git merge-base 229c111 main` = `06e63aa`).
**Data:** 2026-12-01
**Auditor:** Security Auditor (defensivo) — revisão do incremento EVO-002
**Modo:** SOMENTE LEITURA. Única escrita: este arquivo. Nenhum código/teste/README alterado.
**Ferramentas/versões:** Python 3.12.3, `unittest` (176 testes, todos OK). SAST (Bandit/Semgrep/Gitleaks/pip-audit): **indisponíveis** no ambiente → análise estática manual + verificação dinâmica local. Projeto é stdlib-only (sem dependências externas) → varredura de dependências = N/A.

---

## 1. Escopo e superfície nova

Superfície introduzida entre `229c111` e `258a63c` (773 inserções / 51 remoções em 9 arquivos):

| Arquivo | Tipo | Papel na segurança |
|---|---|---|
| `discovery/hosts.py` | **novo** | `expand_target`, `discover_host`, `HostResult`; TCP connect; limites de hosts/portas; re-raise EMFILE/ENFILE |
| `main.py` | modificado | `_run_ordered_jobs` (refactor), `_run_probe_jobs`, `_run_host_jobs`, `_run_discovery`; dispatch `discover`; `os._exit(130)` |
| `CLI/parser.py` | modificado | `_discovery_target`, `_port_list`; `MAX_DISCOVERY_PORTS=32`; subcomando `discover`; lista de subcomandos |
| `README.md` | modificado | documentação de autorização/escopo, semântica `unresponsive`, avisos |
| `discovery/__init__.py`, `CLI/__init__.py`, `fingerprint/__init__.py` | novos | apenas docstrings de pacote |
| `tests/test_hosts.py` | novo | 358 linhas de cobertura do discovery |
| `tests/test_targets.py` | modificado | ajuste do teste de workers/timeout ao refactor de `main.py` |

Regras de I/O externo respeitadas: nenhuma varredura em hosts reais. Alvos usados em dinamismo: **loopback `127.0.0.1`** e **`192.0.2.0/28` (TEST-NET-1, RFC 5737, descarte)** — autorizados pelo contexto da tarefa. Nada destrutivo; nenhuma persistência gravada pelo discovery.

---

## 2. Metodologia e limitações

**Metodologia:** revisão linha-a-linha do `git diff 229c111..evolution/cycle-002`; verificação dinâmica de validação de entrada (bypass matrix); verificação dos guardas de recurso por importação direta; reprodução de exaustão de descritores com `ulimit -n` baixo; execução da suíte (176 testes); confirmação das mitigações do Ciclo 001 no código efetivamente em checkout.

**Limitações / não verificado:**
- **SAST não executada** (Bandit/Semgrep/Gitleaks/pip-audit ausentes). Análise estática foi manual. Projeto stdlib-only; varredura de CVEs de dependências = N/A.
- **Byte NUL** só é testável via API (`parse_args`); via CLI o `execve` do Linux não carrega `\0` em `argv`. Resultado: rejeitado na API.
- **Sem fuzzing** de protocolo/rede e **sem varredura em hosts externos** (regra do AGENTS §3.4). Dinamismo limitado a loopback + TEST-NET.
- O roteamento real de pacotes para `192.0.2.x` depende do ambiente; confirmou-se *black-hole* (timeouts), o que permitiu a reprodução de EMFILE mantendo sockets abertos.
- Plugin/MCP (§7.4): **N/A** — não há sistema de plugins neste incremento.

---

## 3. Resumo por severidade (novos achados SEC2-xxx)

| Severidade | Quantidade | IDs |
|---|---|---|
| **P0 Critical** | 0 | — |
| **P1 High** | 0 | — |
| **P2 Medium** | 0 | — |
| **P3 Low** | 1 | SEC2-001 |
| **INFORMATIONAL** | 1 | SEC2-002 |
| **Total (incremento)** | 2 | — |

> **Não foram identificadas vulnerabilidades P0–P2 na superfície nova.** A superfície de discovery está bem endurecida (ver §5). Os dois itens abaixo são oportunidades de endurecimento / notas defensivas, não falhas exploráveis contra terceiros.

---

## 4. Achados detalhados (formato AGENTS.md §3.4)

### SEC2-001 — `--timeout` sem limite superior permite holds prolongados de socket (auto-afetante)

| Atributo | Detalhe |
|---|---|
| **Componente afetado** | `CLI/parser.py:74-83` (`_positive_float`), consumido por `discovery/hosts.py:113` (`socket.create_connection(..., timeout=timeout)`) |
| **Severidade** | **P3 (Low)** · **Confiança:** Alta |
| **Descrição técnica** | `_positive_float` aceita qualquer valor finito > 0 (ex.: `1e9`, `999999`). Combinado ao maior bloco permitido (`10.0.0.0/22` = 1022 hosts) e `--ports` de até 32 portas, um operador pode manter até 128 sockets (concurrency <= 128) presos por um tempo muito longo. Não há *budget* de tempo total por execução. |
| **Condições necessárias** | Operador fornece `--timeout` extremamente alto junto a bloco grande e lista de portas ampla. **Ação do próprio operador**; não é acionável contra terceiros. Raio de impacto limitado por 1022 hosts e por <=128 sockets simultâneos. |
| **Impacto potencial** | Consumo prolongado de recursos do **próprio** host do operador (sockets/threads ocupados); sensação de travamento. Sem amplificação contra alvos; sem overflow; memória limitada (tupla <=1022 itens). |
| **Evidência** | `_positive_float` (parser.py:79-82) só rejeita `not isfinite` ou `number <= 0`; valores como `--timeout 999999` são aceitos. Teste: `discover 10.0.0.0/22 --timeout 999999 --ports <32 portas>` é aceito e inicia. |
| **Recomendação** | Limitar superiormente `--timeout` (ex.: <= 300 s) e/ou impor um *wall-clock budget* por execução; documentar o teto. Opcionalmente alertar quando `timeout x portas` ultrapassar um limite. |
| **Critério de validação** | `--timeout` acima do teto é rejeitado com `ArgumentTypeError` (exit 2) sem traceback. |

---

### SEC2-002 — `os._exit(130)` em `_run_discovery` exige que o discovery permaneça stateless

| Atributo | Detalhe |
|---|---|
| **Componente afetado** | `main.py` (`_run_discovery` — ramo `except KeyboardInterrupt: os._exit(130)`) |
| **Severidade** | **INFORMATIONAL** · **Confiança:** Alta |
| **Descrição técnica** | `os._exit(130)` encerra o processo imediatamente, sem `ThreadPoolExecutor.shutdown`, sem `atexit` e sem flush de buffers de stdio. |
| **Condições necessárias / impacto hoje** | **Verificado seguro no estado atual** porque (a) o discovery **não grava arquivos nem DB** (somente TCP connect + impressão); (b) sockets usam `with socket.create_connection(...)` no caminho normal e são reciclados pelo SO no exit; (c) todos os `print` por host usam `flush=True` (main.py), e a linha de resumo final não é atingida no interrupt. **Risco residual futuro:** se o discovery ganhar saída para arquivo/DB ou passar a depender de stdout bufferizado, `os._exit` poderá truncar saída ou afetar integridade. |
| **Evidência** | `git log` — `6705339 fix(cli): exit immediately on scan interruption [AUDIT-001 item 8]` traz o mesmo padrão para a comunicação; o incremento EVO-002 o reutiliza em `_run_discovery`. Teste `test_interrupt_prints_message_and_exits_130` (test_hosts.py) cobre o comportamento. |
| **Recomendação** | Manter o discovery **stateless**. Se futuramente persistir resultados: dar flush/close explícito dos recursos antes do exit ou evitar `os._exit` nesse caminho. |
| **Critério de validação** | Interrupção durante `discover` produz mensagem limpa, exit 130, sem corrupção de arquivo/DB (N/A hoje, por não haver escrita). |

---

## 5. Áreas verificadas sem achados (cobertura real)

### A. Credenciais e segredos
- **Sem segredos** nas linhas adicionadas (grep de `password|secret|api_key|token|BEGIN PRIVATE|AKIA…|ghp_…` → vazio). Nenhum `.env`/`.pem` no repo; `.gitignore` cobre `.env`, `*.sqlite3`, venvs.

### B. Autenticação/autorização da aplicação
- Sem novo mecanismo de arquivo (nenhum `open()`/`Path`/escrita em `discovery/hosts.py` — confirmado por grep). Sem permissões novas. Refatoração de `main.py` **não toca** o aviso de bind não-loopback (SEC-004), confirmado por diff/grep.

### C. APIs/integrações
- `discover` **não chama rede externa**: para hostname, `expand_target` resolve para IPs via `resolve_ipv4` (getaddrinfo do SO) **antes** do probing; o probing recebe IPs (sem DNS por host). Sem URLs, sem HTTP; sem superfície de redirect (SEC-003 intacto, fora do diff).

### D. Segurança de agentes / plugins (§7.4)
- **N/A** — nenhum sistema de plugins/MCP neste incremento.

### E. Dependências/infraestrutura
- **Nenhuma dependência nova.** `discovery/hosts.py` importa apenas stdlib: `errno`, `ipaddress`, `socket`, `dataclasses`, `typing`. Sem `subprocess`/`os.system`/`eval`/`exec`/`pickle`. Única primitiva "sensível" no diff é `os._exit(130)` (SEC2-002).

### Verificações específicas de entrada (executadas)
| Tentativa de bypass | Resultado | Exit | Traceback |
|---|---|---|---|
| `10.0.0.0/8`, `0.0.0.0/0`, `255.255.255.255/0`, `192.168.0.0/16`, `10.0.0.0/21`, `1.2.3.4/1` | rejeitado **antes de materializar** ("contains N hosts; limit is 1024") | 2 | não |
| CIDR IPv6 `2001:db8::/32`, `::1`, `http://…`, `*`, host com espaço | ArgumentTypeError | 2 | não |
| CIDR malformados (`/`, `abc/def`, `/0`, `1/2`, `10.0.0.0/33`, `999.0.0.0/24`, `10.0.0.0/ 24`) | ArgumentTypeError | 2 | não |
| hostname >253 caracteres | rejeitado | 2 | não |
| `--ports 0`, `--ports 65536`, `--ports 22,,80`, 33 portas distintas | rejeitado | 2 | não |
| `--concurrency 0`, `--concurrency 129` | rejeitado | 2 | não |
| `--timeout 0`, `--timeout nan`, `--timeout inf`, `--timeout -1` | rejeitado | 2 | não |
| NUL (`exa\x00mple.com`, `192.0.2.1\x00`) via API | rejeitado | — | não |
| string de portas gigante (30k×"22") | dedup→1, sem crash | 0 | não |

### Verificações de recurso
- **Guarda antes de materializar:** `expand_target` calcula `usable` e compara com `max_hosts` **antes** de `network.hosts()` (hosts.py). Provado: `/0`,`/8`,`/16`,`/21` rejeitados; `/22`→1022 aceito.
- **Semântica de CIDR correta:** `/32`→1 host; `/31`→2; `/30`→2 (exclui rede/broadcast); host-bits normalizados (`strict=False` em `parser._discovery_target` e `expand_target`). `10.0.0.5/24`→`10.0.0.0/24`.
- **Concurrency <= 128** (`_concurrency`, parser.py:91) e **workers <= nº de hosts** (`_run_ordered_jobs`: `workers = max(1, min(concurrency, len(items)))`); confirmado em runtime: 14 hosts + `--concurrency 128` ⇒ 14 workers.
- **Timeout por connect** aplicado a cada tentativa; `--ports` limitado a 32 distintos (`_port_list`).

### F. Exaustão de descritores — **reproduzida**
- `discover_host` re-lança `EMFILE`/`ENFILE` (hosts.py) ⇒ surfaced em `_run_discovery` como mensagem acionável, exit 1, **sem traceback**.
- **Reprodução real** (`192.0.2.0/28`, `--concurrency 128 --timeout 3 --ports 80` / `-v`):
  - `ulimit -n 24` → 14/14 varridos, exit **0** (backs o cap de workers).
  - `ulimit -n 16` → `error: too many open files during scan; reduce --concurrency or increase the file descriptor limit (ulimit -n)`, exit **1**, **0 tracebacks**.
  - `ulimit -n 12` e `-n 10` → idem, exit **1**, **0 tracebacks**.
- Caso literal da tarefa (`discover 192.0.2.1 --concurrency 8`): 1 host ⇒ 1 worker ⇒ `unresponsive`, exit 0, sem traceback (não pode exaurir fd).

### Semântica de autorização/uso
- **README** documenta: autorização explícita (linhas 7, 165, 322); `unresponsive` ≠ host desligado ("o comando **não afirma** que o host esteja inativo", linhas 158-161, 317-318); aviso de amplificação UDP (319-322).
- **Não destrutivo:** discovery faz apenas TCP connect. **Sem amplificação por padrão:** defaults = concurrency 10, portas 22/80/443, timeout 1s, <=1024 hosts ⇒ no máximo ~3066 SYNs TCP (tamanho de handshake; sem amplificação). Não há scan agressivo por padrão.

### Interrupção
- `os._exit(130)`: ver SEC2-002 — seguro hoje (stateless; prints com `flush=True`; sockets fechados por `with`/SO). Sockets fechados no caminho normal via context manager de `create_connection`.

---

## 6. Estado das mitigações do Ciclo 001 (confirmação)

Todas **presentes** no código em checkout e **não afetadas** pela refatoração de `main.py` (o diff de `main.py` só reescreveu o agendamento de jobs e adicionou o discovery; os guardas pré-existentes seguem intactos):

| ID Ciclo 001 | Status | Evidência no código atual | Impacto do refactor de main.py |
|---|---|---|---|
| **SEC-001** (P1 path traversal `NETWORK_SCANNER_DB_PATH`) | **MITIGADA** | `knowledge/database.py`: rejeita `..` (L68-69), `%2f`/`%5c` (L20-23), symlink folha/pai (L28-45, SEC-014) | Nenhum — `knowledge/*` fora do diff |
| **SEC-002** (P2 DB 0644) | **MITIGADA** | `os.open(..., 0o600)` em `knowledge/database.py:88` | Nenhum |
| **SEC-003** (P2 redirect SSRF) | **MITIGADA** | `_IanaRedirectHandler` + `_validate_iana_origin` restrito a `https://www.iana.org` (`knowledge/api.py:26-46,61`) | Nenhum |
| **SEC-004** (P2 bind `0.0.0.0` sem aviso) | **MITIGADA** | aviso em `main.py:192-198` quando `bind_address` não é loopback | **Não tocado** (grep do diff = vazio para `is_loopback`/`bind`) |
| **VAL-001 / SEC-008** (mascarar EMFILE) | **MITIGADA e estendida** | probes re-raise `EMFILE/ENFILE` (`discovery/tcp.py:45-46`, `discovery/hosts.py`); `_FILE_DESCRIPTOR_ERROR` acionável em `main.py` | Reforçado: mesmo tratamento no novo caminho discovery; reproduzido ao vivo (§5.F) |

Resultado de regressão: suíte completa **176/176 OK** (`python3 -m unittest discover -s tests`), coletor confirma 176 casos.

---

## 7. Veredito de segurança do incremento

## APROVADO COM RESSALVAS

**Justificativa:** o incremento EVO-002 introduz a superfície `discover` com validação de entrada robusta (todos os bypass testados → exit 2, sem traceback), guardas de recurso aplicados **antes** de materializar listas, teto de hosts (1024) e portas (32), concorrência limitada (<=128, workers <= hosts), tratamento de EMFILE/ENFILE re-lançado e reportado de forma acionável, ausência de I/O de arquivo, de execução dinâmica e de novas dependências. **Nenhum achado P0–P2.** As mitigações do Ciclo 001 permanecem presentes e não foram regredidas.

**Ressalvas (não bloqueiam o incremento, mas devem ser endereçadas/confirmadas por humano):**
1. **SEC2-001 (P3):** teto para `--timeout` inexistente — recomendação de endurecimento (auto-afetante, sem amplificação).
2. **SEC2-002 (Info):** `os._exit(130)` é seguro **apenas** porque o discovery é stateless; qualquer evolução futura que adicione persistência deve rever esse caminho.
3. **Risco residual herdado — VAL-006:** a política de merge quanto ao `NETWORK_SCANNER_DB_PATH` (SEC-001) permanece como **decisão humana** aberta desde o Ciclo 001 (MASTER_REPORT). O código já rejeita `..`, `%2f/%5c` e symlinks; falta definir a política/limite de diretório aceitável. → **NEEDS_HUMAN_REVIEW.**

---

## 8. Necessidade de revisão humana

- **VAL-006 / política `NETWORK_SCANNER_DB_PATH`:** decisão de política (permitir override apenas dentro de um diretório base confiável). herança do Ciclo 001, não reintroduzida aqui.
- **SAST não executada** por indisponibilidade de ferramentas; recomenda-se rodar Bandit/Semgrep quando disponíveis sobre `discovery/hosts.py`, `main.py`, `CLI/parser.py`.
- **Confirmar em ambiente autorizado real:** comportamento de `up`/`unresponsive` e EMFILE contra um host de laboratório com porta aberta/fechada (a suíte já cobre loopback; o roteamento de TEST-NET varia por ambiente).

---

*Relatório gerado pelo Security Auditor (defensivo), modo somente leitura. Nenhuma alteração fora de `docs/evolution/SECURITY_REVIEW_CYCLE_002.md`.*
