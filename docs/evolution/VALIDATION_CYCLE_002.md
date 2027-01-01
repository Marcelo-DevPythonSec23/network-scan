# VALIDATION_CYCLE_002 — Validação Independente das Correções do EVO-002 (REV-001, REV-003, REV-004, SEC2-001)

**Papel:** QA Validator independente (somente leitura em código, testes e README).
**Branch validada:** `evolution/cycle-002`, HEAD `cff3b46c3ec566488e68f549e9483eb649d4c2e3`.
**Incremento original:** `829c5cc` (pacotes) + `258a63c` (descoberta IPv4). **Correções validadas:** `cff3b46`.
**Base da auditoria:** `229c11185dffd1ac6e3fc497abbc34e14d5e3eba`.
**`main`:** `06e63aa66cdbe8968de9527ddbe1b40497769ca9` (intacta, verificada).
**Data/hora da validação:** 2026-12-01T20:03Z (executada integralmente por este agente).
**Ambiente:** Linux, kernel `7.0.0-44-generic`, Python 3.12.3, repositório em `/home/marcelo/projetos/scan`.
**Única escrita produzida por esta validação:** este arquivo (`docs/evolution/VALIDATION_CYCLE_002.md`) + temporários em `/tmp/opencode` (removidos ao final).
**Nenhum código, teste ou README de produção foi alterado.** Verificado por `git status --porcelain --untracked-files=no` (vazio) antes e depois.

---

## 1. Estado do repositório (verificado, não declarado)

```
$ git branch -v
  audit/fix-cycle-001 229c111 fix(knowledge): reject symlinked and percent-encoded database override paths [AUDIT-001 ciclo 3]
* evolution/cycle-002 cff3b46 fix(discovery): cap hostname expansion and timeout, report EMFILE summary [EVO-002 REV-001/003/004 SEC2-001]
  main                06e63aa feat: Network Scanner CLI with TCP/UDP discovery, raw communication sessions and complete test suite

$ git log --oneline -5
cff3b46 fix(discovery): cap hostname expansion and timeout, report EMFILE summary [EVO-002 REV-001/003/004 SEC2-001]
258a63c feat(discovery): add TCP-based IPv4 host discovery [EVO-002]
829c5cc chore(packaging): declare CLI, discovery and fingerprint packages [AUDIT-001 QA-006]
229c111 fix(knowledge): reject symlinked and percent-encoded database override paths [AUDIT-001 ciclo 3]
7a7cd65 fix(discovery): surface file-descriptor exhaustion instead of masking it as port state [AUDIT-001 item 7 ciclo 2]

$ git status --short
?? AGENTS.md
?? docs/

$ git status --porcelain --untracked-files=no
(vazio → working tree dos arquivos rastreados é idêntico a HEAD cff3b46)
```

- **`main` intacta:** `git rev-parse main` = `06e63aa66cdbe8968de9527ddbe1b40497769ca9` — ponteiro não alterado.
- **`229c111` é ancestral de `evolution/cycle-002`** (`git merge-base --is-ancestor` → 0).
- **`AGENTS.md` e `docs/` são untracked** e, portanto, **não podem** entrar em diff versionado.

```
$ git diff 229c111..evolution/cycle-002 --stat
 CLI/__init__.py         |   1 +
 CLI/parser.py           |  93 ++++++++++-
 README.md               |  88 +++++++++--
 discovery/__init__.py   |   1 +
 discovery/hosts.py      | 137 ++++++++++
 fingerprint/__init__.py |   1 +
 main.py                 | 136 +++++++++++---
 tests/test_hosts.py     | 400 +++++++++++++++++++++++++++++++++++++++++++++++++
 tests/test_targets.py   |  42 ++++--
 9 files changed, 848 insertions(+), 51 deletions(-)

$ git diff --name-only 229c111..evolution/cycle-002 | grep -E "^(docs/|AGENTS\.md)"
(sem resultado → o diff não toca docs/ nem AGENTS.md)
```

### 1.1 Confirmação de que `cff3b46` contém apenas as 4 correções + testes + README

```
$ git diff --name-status 258a63c..cff3b46
M	CLI/parser.py
M	README.md
M	discovery/hosts.py
M	main.py
M	tests/test_hosts.py
```

Mapeamento 1:1 com os achados, confirmado no diff integral (lido por completo):

| Arquivo | Mudança | Achado |
|---|---|---|
| `CLI/parser.py` | `MAX_DISCOVERY_TIMEOUT = 300.0` + `_discovery_timeout()`, aplicado **apenas** ao `discovery.add_argument("--timeout", ...)` | SEC2-001 |
| `discovery/hosts.py` | ramo hostname de `expand_target` compara `len(resolved) > max_hosts` e levanta `ValueError` | REV-001 |
| `main.py` | `_print_discovery_summary()` criada e usada nos **3** pontos de saída (`grep -n` → L135 def, L166, L185, L191) | REV-003 |
| `README.md` | dedup de `--ports`, normalização de CIDR, limite p/ hostnames, teto de 300 s | REV-004 + doc SEC2-001 |
| `tests/test_hosts.py` | 5 testes novos + 2 asserts acrescentados a um teste existente | cobertura das 4 correções |

**Conclusão do item 1: PASSED** — escopo exato, sem alterações fora do incremento, sem docs/AGENTS.md, `main` intacta.

---

## 2. Tabela-resumo por área

| # | Área | Estado | Evidência principal | Observações |
|---|---|---|---|---|
| 1 | Git / integridade de branches | **PASSED** | `git branch -v`, `git log`, `git rev-parse main` | main em 06e63aa; working tree == cff3b46; docs/AGENTS.md fora do diff |
| 2 | Escopo do diff (cff3b46) | **PASSED** | `git diff --name-status 258a63c..cff3b46` | 5 arquivos = 4 correções + testes + README, nada mais |
| 3 | Suíte de regressão completa | **PASSED** | `python3 -m unittest discover -s tests` → **181 tests ... OK** (3x consecutivas); baseline `229c111` em cópia temporária → **144 tests ... OK** | delta real +37 (32 do incremento + 5 das correções) |
| 4 | Testes do novo módulo | **PASSED** | `python3 -m unittest -v tests.test_hosts` → **37 tests ... OK** | os 5 testes exigidos existem e passam; teste EMFILE pré-existente foi **reforçado**, não enfraquecido |
| 5 | REV-001 — limite em hostnames | **PASSED** | resolver mockado: 1025 rejeitado / 1024 aceito; CIDR /8,/21 rejeitados, /22 aceito; rejeições em ~0,03 ms (sem materializar) | causa raiz corrigida no ramo hostname de `expand_target` |
| 6 | SEC2-001 — teto de `--timeout` | **PASSED** | `--timeout 301` → exit 2, "timeout must be at most 300 seconds", 0 traceback; `--timeout 300` → exit 0 | teto **não** aplicado ao scan (`-t 301` e `-t 999999` aceitos, exit 0) nem à comunicação (`--help` de todos os subcomandos) |
| 7 | REV-003 — resumo na saída EMFILE | **PASSED** | EMFILE real com `ulimit -n 16` → msg acionável + `0 host(s) up out of 14 scanned`, exit 1, 0 traceback; mock em processo para o caminho de submissão | 3 caminhos cobertos; `OSError` genérico **não** é engolido |
| 8 | REV-004 — README | **PASSED** | leitura da seção `discover` + verificação empírica (dedup, normalização, limite hostname) | compatível com o código; ver §6 |
| 9 | Regressão funcional (CLI) | **PASSED** | 15+ execuções reais (§7) | nenhuma regressão; cenários de entrada inválida todos exit 2 |
| 10 | Processo / documentação do ciclo | **PASSED (com ressalva informativa)** | `CYCLE_002.md` §8 e contagens | números conferem (181); §5/§6 ficaram desatualizados em relação ao teto — ver §9 VAL2-004 |

**Veredicto das correções do ciclo: PASSED** — os quatro achados (REV-001, REV-003, REV-004, SEC2-001) estão **fechados com evidência executada**, sem regressão funcional. Nenhum item exige intervenção humana obrigatória neste incremento.

---

## 3. Testes executados (comando + resultado real)

### 3.1 Suíte completa — 3 execuções independentes

```
$ python3 -m unittest discover -s tests
.........................................................................................................................................................................SIGINT shutdown measured in 0.004s
............
----------------------------------------------------------------------
Ran 181 tests in 3.600s

OK

$ (repetido)  Ran 181 tests in 3.719s  OK
$ (repetido)  Ran 181 tests in 3.735s  OK
$ (repetido)  Ran 181 tests in 3.665s  OK
```

**Contagem real: 181 testes, 0 falhas, 0 erros, 0 skips.** Contagem declarada em `CYCLE_002.md` §8 (181) **confere**.

### 3.2 Baseline comparativo (prova de que nada foi removido)

Executado em cópia do repositório em `/tmp/opencode/validator-evo002-baseline`, com checkout de `229c111` na cópia (repositório original intacto, `git status --porcelain --untracked-files=no` vazio):

```
$ git checkout -q 229c111   →  BASELINE HEAD: 229c111
$ python3 -m unittest discover -s tests
...ERROR: port knowledge update failed: download failed
.........
----------------------------------------------------------------------
Ran 144 tests in 3.504s

OK
```

**Delta real: 144 → 181 = +37 testes.** `tests/test_hosts.py` não existe no baseline. Métodos `def test_` por arquivo, baseline vs. HEAD:

| Arquivo | 229c111 | cff3b46 |
|---|---|---|
| `tests/test_hosts.py` | (não existe) | 37 |
| `tests/test_targets.py` | 39 | 39 |
| `tests/test_scanners.py` | 36 | 36 |
| `tests/test_knowledge.py` | 30 | 30 |
| `tests/test_network.py` | 24 | 24 |
| `tests/test_fingerprint.py` | 16 | 16 |

Nenhum arquivo fora de `tests/test_hosts.py` foi tocado por `cff3b46` (`git diff --name-status 258a63c..cff3b46` confirma). O diff de `258a63c..cff3b46` em `tests/test_hosts.py` é **100% aditivo** (nenhuma remoção). O teste pré-existente `test_file_descriptor_exhaustion_has_actionable_error` recebeu **asserts novos** (`"0 host(s) up out of 2 scanned"`, `stdout == ""`) — **reforço, não enfraquecimento**.

*Nota sobre a discrepância 145 métodos/144 executados no baseline:* mantida idêntica após o incremento (1 método auxiliar não coletado em `tests/test_knowledge.py`), comportamento inalterado — não é regressão.

### 3.3 Módulo novo, verboso

```
$ python3 -m unittest -v tests.test_hosts
...
Ran 37 tests in 0.183s

OK
```

Os 5 testes exigidos pelo escopo, todos executados e `ok`:

```
test_hostname_above_the_limit_is_rejected   (tests.test_hosts.ExpandTargetTests) ... ok
test_hostname_at_the_limit_is_accepted      (tests.test_hosts.ExpandTargetTests) ... ok
test_discover_rejects_timeout_above_the_cap (tests.test_hosts.DiscoveryParserTests) ... ok
test_discover_accepts_timeout_at_the_cap    (tests.test_hosts.DiscoveryParserTests) ... ok
test_file_descriptor_exhaustion_while_submitting_also_summarizes (tests.test_hosts.DiscoveryFlowTests) ... ok
```

O resumo parcial no teste EMFILE pré-existente também está presente e passa:

```
test_file_descriptor_exhaustion_has_actionable_error (tests.test_hosts.DiscoveryFlowTests) ... ok
   → contém "0 host(s) up out of 2 scanned" (verificado no fonte, L322)
```

### 3.4 Compilação

```
$ python3 -m compileall -q CLI discovery fingerprint knowledge network tests main.py
compileall: OK
```

---

## 4. Verificação por achado

### REV-001 — limite de 1024 não aplicado a hostnames — **PASSED (fechado)**

**Critério de aceitação:** `expand_target` aplica `max_hosts` ao total resolvido de um hostname; 1025 endereços rejeitados, 1024 aceitos; caminho CIDR mantém o limite; guard antes de materializar o bloco; erro mapeia para exit 2 no CLI.

**Causa raiz inspecionada** (`discovery/hosts.py` L77-87, confirmado no diff e na leitura do arquivo): o ramo `else` do hostname fazia `return resolve_ipv4(target)` sem qualquer comparação. A correção insere a comparação no próprio ramo — **correção de causa raiz**, não de sintoma.

**Reprodução independente com resolver mockado** (script próprio em `/tmp/opencode/val2-tmp/rev001.py`, não reutiliza os testes do implementador):

```
MAX_DISCOVERY_HOSTS = 1024
[OK]   1025 resolved REJECTED -> ValueError: target many.example resolves to 1025 hosts; the discovery limit is 1024 hosts per run
[OK]   1024 resolved ACCEPTED -> 1024 hosts (exact 1024 = at limit)
[OK]   10 resolved with max_hosts=10 -> 10 hosts
[OK]   10 resolved REJECTED with max_hosts=9 -> ValueError: target ten.example resolves to 10 hosts; the discovery limit is 9 hosts per run
[OK]   CIDR 10.0.0.0/8: expected reject, got reject (target 10.0.0.0/8 contains 16777214 hosts; the discovery limit is 1024 hosts per run)
[OK]   CIDR 10.0.0.0/21: expected reject, got reject (target 10.0.0.0/21 contains 2046 hosts; the discovery limit is 1024 hosts per run)
[OK]   CIDR 10.0.0.0/22: expected accept, got accept (1022 hosts)
[OK]   resolver error propagates: gaierror: boom
```

**Caminho CIDR mantém o limite e não materializa antes de checar** — medição de tempo (`rev001_timing.py`):

```
0.0.0.0/0          0.110 ms  REJECTED: ... contains 4294967294 hosts; the discovery limit is 1024 hosts per run
10.0.0.0/8         0.039 ms  REJECTED: ... contains 16777214 hosts; ...
255.0.0.0/8        0.030 ms  REJECTED: ... contains 16777214 hosts; ...
10.0.0.0/21        0.031 ms  REJECTED: ... contains 2046 hosts; ...
1.2.3.4/1          0.034 ms  REJECTED: ... contains 2147483646 hosts; ...
0.0.0.0/1          0.027 ms  REJECTED: ... contains 2147483646 hosts; ...
```

Todas as rejeições em <0,11 ms — `network.hosts()` não é chamado antes do guard (`usable` deriva de `num_addresses`, O(1)).

**Mapeamento para exit 2 no CLI** (mock em processo, `det2.py`):

```
[hostname-over-limit] exit=2
   stderr tail: 'error: target many.example resolves to 1025 hosts; the discovery limit is 1024 hosts per run'
   stdout=''
```

**Regressão positiva:** `discover localhost --ports 9 --timeout 1 -v` → `127.0.0.1 up (TCP/9 closed (RST))`, exit 0 (hostname normal continua funcionando).

---

### SEC2-001 — `--timeout` sem teto no `discover` — **PASSED (fechado)**

**Critério de aceitação:** valor acima do teto rejeitado com `ArgumentTypeError` (exit 2) sem traceback; valor no teto aceito; escopo restrito ao `discover`.

**Execuções reais** (todas com 0 traceback):

| Comando | Saída | Exit |
|---|---|---|
| `python3 main.py discover 127.0.0.1 --timeout 301 --ports 9` | `main.py discover: error: argument --timeout: timeout must be at most 300 seconds` | **2** |
| `python3 main.py discover 127.0.0.1 --timeout 300 --ports 9 -v` | `127.0.0.1 up (TCP/9 closed (RST))` + `1 host(s) up out of 1 scanned` | **0** |
| `python3 main.py discover 127.0.0.1 --timeout 300.5 --ports 9` | `timeout must be at most 300 seconds` | 2 |
| `python3 main.py discover 127.0.0.1 --timeout 1e9 --ports 9` | `timeout must be at most 300 seconds` | 2 |
| `python3 main.py discover 127.0.0.1 --timeout inf --ports 9` | `timeout must be a finite number greater than zero` | 2 |
| `python3 main.py discover 127.0.0.1 --timeout 0 --ports 9` | `timeout must be a finite number greater than zero` | 2 |
| `python3 main.py discover 127.0.0.1 --timeout -1 --ports 9` | `timeout must be a finite number greater than zero` | 2 |

**Escopo confirmado por inspeção e por execução — o teto NÃO foi aplicado ao scan normal:**

```
$ python3 main.py --help
  -t TIMEOUT, --timeout TIMEOUT   Timeout in seconds (default: 1)        ← sem menção a teto

$ python3 main.py 127.0.0.1 -p 9 --timeout 301      → TCP/9: closed (127.0.0.1)      EXIT=0
$ python3 main.py 127.0.0.1 -p 9 --timeout 999999   → TCP/9: closed (127.0.0.1)      EXIT=0
$ python3 main.py 127.0.0.1 -p 9 --mode udp --timeout 301 → UDP/9: closed EXIT=0
```

**Escopo confirmado nos comandos de comunicação** — `--help` de `connect`, `listen`, `udp-connect`, `udp-listen`: todos exibem `--timeout ... Fallback timeout for connect/receive phases (default: 30)` **sem teto**; `_add_communication_timeouts` continua usando `_positive_float` (inspecionado no diff: `CLI/parser.py` L139-151 intacto).

**Avaliação do valor de 300 s e da documentação:** a escolha é **razoável e alinhada à recomendação original** — `SECURITY_REVIEW_CYCLE_002.md` §4 recomendava explicitamente "Limitar superiormente `--timeout` (ex.: <= 300 s)". 300 s é 300× o default (1 s), permanece muito acima de qualquer probe real em loopback/LAN e ainda é finito o bastante para não "segurar" sockets indefinidamente. O teto está **documentado em três lugares**: `README.md` (tabela de opções "padrão 1; máximo 300" e o parágrafo "O teto de 300 segundos por probe limita quanto tempo sockets podem ficar ocupados em uma execução"), `--help` do subcomando ("default: 1; at most 300") e `CYCLE_002.md` §8. Compatibilidade preservada para todo valor ≤ 300 s.

---

### REV-003 — saída por EMFILE sem resumo — **PASSED (fechado)**

**Critério de aceitação:** mensagem acionável seguida do resumo parcial `N host(s) up out of M scanned`, exit 1, sem traceback, nos caminhos de worker e de submissão.

**Causa raiz inspecionada** (`main.py`): extração da impressão do resumo para `_print_discovery_summary()` e uso nos **3** pontos de saída — caminho normal (L191), EMFILE detectado no resultado do worker (L166) e EMFILE lançado durante a submissão/iteração (L185). É uma **correção de causa raiz** (função única, pontos de saída unificados), não um copy-paste.

**Reprodução real de EMFILE** (TEST-NET-1, RFC 5737, descarte):

```
$ bash -c 'ulimit -n 16; timeout 90 python3 main.py discover 192.0.2.0/28 --ports 9 --timeout 1 --concurrency 16 -v'
--- STDOUT (13 linhas) ---
192.0.2.1  unresponsive (no reachability signal from TCP ports 9; last observation: TCP/9 timeout)
   ... (até)
192.0.2.13 unresponsive (no reachability signal from TCP ports 9; last observation: TCP/9 timeout)
--- STDERR (tail) ---
INFO: starting host discovery for 192.0.2.0/28
error: too many open files during scan; reduce --concurrency or increase the file descriptor limit (ulimit -n)
0 host(s) up out of 14 scanned
EXIT=1 | traceback count: 0
```

Confirma todos os elementos exigidos: **mensagem acionável** (`reduce --concurrency` / `ulimit -n`), **resumo parcial** (`0 host(s) up out of 14 scanned`), **exit 1**, **zero tracebacks**.

**Caminho de falha na submissão (mock em processo, `rev003_submit.py`)** — reprodução independente, sem depender do teste do implementador:

```
--- EMFILE on submit ---   status=1, stdout=''
    stderr tail: 'error: too many open files ... (ulimit -n)\n0 host(s) up out of 2 scanned'
--- ENFILE on submit ---   status=1, stdout=''
    stderr tail: 'error: too many open files ... (ulimit -n)\n0 host(s) up out of 2 scanned'
--- generic OSError on submit (EPIPE) ---   OSError propagated: [Errno 32] broken pipe
--- EMFILE on worker, 1 host already up ---   status=1
    stdout='192.168.1.1 up (TCP/80 open)\n'
    stderr tail: 'error: too many open files ...\n1 host(s) up out of 2 scanned'
```

O contador parcial reflete corretamente os hosts já processados (`1 host(s) up` quando um host havia subido antes da exaustão) e **`OSError` não-EMFILE/ENFILE continua propagando** — o except não foi alargado indevidamente.

**Determinismo sob concorrência** (`det3.py` + CLI): ordem de submissão preservada com concorrência 1/4/16 (14 hosts, sleeps invertidos), e via CLI `192.0.2.0/28` com `--concurrency 1` vs `16` produziu **saída idêntica** (`diff` vazio, "IDENTICAL ORDER: YES").

---

### REV-004 — README sem dedup de portas/normalização de CIDR — **PASSED (fechado)**

**Critério de aceitação:** a seção `discover` do README documenta dedup de portas, normalização de CIDR com host bits e o limite aplicado a hostnames, compatível com o código.

**Texto efetivo** (`README.md` L142-173):

> A lista de `--ports` preserva a ordem informada e remove repetições: `80,443,80` equivale a `80,443`. Blocos CIDR com bits de host são normalizados para o endereço de rede: `192.168.1.7/30` é interpretado como `192.168.1.4/30`. O limite de 1024 endereços vale tanto para blocos CIDR quanto para o total de endereços IPv4 devolvidos pela resolução de um hostname.

**Verificação empírica contra o código** (`rev004.py`):

```
target normalizado      : '192.168.1.4/30'   (README claim: 192.168.1.4/30)   ✓
ports dedup + ordem     : (80, 443)          (README claim: (80, 443))        ✓
ports dedup ordem 2     : (443, 80, 22)
timeout default         : 1.0                concurrency: 10   ports: (80, 443)
_port_list('80, 443')=(80,443); ('80,443,80,443,80')=(80,443); ('9,9,9')=(9,)
```

- `target | ... até 1024 endereços` → agora **verdadeiro** para hostnames também (REV-001 fechado).
- `--ports | ... até 32 distintas` → verdadeiro (`_port_list` dedup antes de contar).
- `--timeout | ... máximo 300` → verdadeiro (SEC2-001 fechado).

**Outras afirmações do README conferidas:** separação stdout/stderr do resumo, `up` = open|RST, portas em ordem com parada na primeira resposta, `unresponsive` não prova host inativo, limite de 1024 para blocos (executado: `/8` rejeitado), `N host(s) up out of M scanned`, ausência de ICMP/ARP/SYN, "não há scan de portas sobre bloco CIDR" (verdadeiro), roadmap "Concluído: descoberta de hosts" (verdadeiro), teste `DocumentationTests` (README × limitações) passa na suíte.

**Único ressalva documental remanescente** (informativa, pré-existente): a árvore de arquitetura (§ Arquitetura atual) lista `CLI/parser.py` mas **não** `CLI/banner.py` — omissão que já existia no baseline `229c111` (verificado: `grep banner README.md` no baseline só encontra menção em texto corrido), portanto **não é regressão deste incremento**. Da mesma forma, os três novos `__init__.py` de 1 linha não aparecem na árvore, seguindo o padrão parcial já existente (só `network/__init__.py` é listado). Nenhuma afirmação do README sobre o `discover` contradiz o código.

---

## 5. Regressões encontradas

**Nenhuma regressão funcional identificada.** Todos os cenários de regressão obrigatórios foram executados:

| Cenário | Resultado | Exit |
|---|---|---|
| `python3 main.py discover --help` | usage + opções (`--ports` default `22,80,443`, `--concurrency` 1-128 default 10, `--timeout` "at most 300"), **sem banner** | 0 |
| `discover 127.0.0.1 --ports 9 --timeout 1` | stdout: `127.0.0.1 up (TCP/9 closed (RST))`; stderr: banner + `1 host(s) up out of 1 scanned` | **0** |
| listener TCP efêmero em 127.0.0.1:43579 | `127.0.0.1 up (TCP/43579 open)` + `1 host(s) up out of 1 scanned` | **0** |
| `discover 10.0.0.0/8 --ports 80` | `error: target 10.0.0.0/8 contains 16777214 hosts; the discovery limit is 1024 hosts per run` | **2** |
| `discover 127.0.0.0/30 --ports 9 -v` | `127.0.0.1 up ...`, `127.0.0.2 up ...`, `2 host(s) up out of 2 scanned` | **0** |
| `discover 2001:db8::/64` | `error: argument target: discovery target must be an IPv4 address, hostname or IPv4 CIDR` | 2 |
| `discover https://example.com` | idem (target) | 2 |
| `discover 127.0.0.1 --ports 0` | `error: argument --ports: port must be between 1 and 65535` | 2 |
| `discover 127.0.0.1 --ports 80,` | `error: argument --ports: ports must be a comma-separated list of port numbers` | 2 |
| `discover 127.0.0.1 --ports ""` | `ports must be a comma-separated list of port numbers` | 2 |
| `discover 127.0.0.1 --ports 65536` | `port must be between 1 and 65535` | 2 |
| 33 portas distintas (1000-1032) | `error: argument --ports: discovery accepts at most 32 ports` | 2 |
| `discover 127.0.0.1 --concurrency 129` | `concurrency must be between 1 and 128` | 2 |
| `127.0.0.1 -p 9 --timeout 1` (scan TCP) | `TCP/9: closed (127.0.0.1)` | **0** |
| `127.0.0.1 -p 9 --mode udp --timeout 1` (scan UDP) | `UDP/9: closed (127.0.0.1)` | **0** |
| `127.0.0.1 --timeout 1` (perfil default, SQLite) | `TCP/3389 ... TCP/8443: closed` | **0** |
| `discover localhost --ports 9 --timeout 1 -v` | `127.0.0.1 up (TCP/9 closed (RST))` | 0 |
| `discover 127.0.0.1/32 --ports 9 -v` | `127.0.0.1 up ...` | 0 |
| `discover 192.0.2.1 --ports 9 --timeout 1 -v` (TEST-NET-1) | `unresponsive (... TCP/9 timeout)`, `0 host(s) up out of 1 scanned` | 0 |
| `discover 0.0.0.0 --ports 9` (REV-002, pré-existente) | `0.0.0.0 up (TCP/9 closed (RST))` — comportamento **inalterado**, pré-existente no scan | 0 |
| SIGINT durante `discover 192.0.2.0/28` (subprocesso real) | `host discovery interrupted`, **0 tracebacks** | interrompido |

Resistência a entrada gigante: `_port_list` com 30.000 repetições de `22` → `(22,)` em 18,7 ms, sem crash. 40 entradas com duplicatas → 20 distintas, aceito.

Comunicação (smoke test real `listen`/`connect` em loopback): conexão estabelecida nos dois lados, exit 0. A mensagem `network error: interactive mode requires stdin and the network socket to be selectable on this platform` aparece porque o stdin do teste é um pipe — **reproduzida identicamente no baseline `229c111`** (mesma saída, mesmo exit), confirmando tratar-se de limitação do ambiente de teste, **não** de regressão.

---

## 6. Novos problemas (VAL2-xxx)

| ID | Título | Severidade | Confiança | Evidência |
|---|---|---|---|---|
| VAL2-001 | No caminho de aborto por EMFILE, o denominador do resumo (`len(hosts)`) conta os hosts **expandidos**, não os efetivamente sondados: com `ulimit -n 16` sobre `192.0.2.0/28`, 13 hosts foram impressos e o resumo disse `0 host(s) up out of 14 scanned`. "Scanned" superestima contagem real de sondagens naquele run. | **P4/Informativo** | Alta (executado, §4 REV-003) | saída real do EMFILE |
| VAL2-002 | Os testes de regressão do teto assertam apenas `SystemExit`, sem verificar o código de saída 2 nem a mensagem "at most 300"; o valor exato no limite é verificado, o valor acima do limite não tem seu texto verificado. | **P4/Informativo (força de teste)** | Alta (lido no fonte, `tests/test_hosts.py` L75-87) | §3.3 |
| VAL2-003 | `test_hostname_at_the_limit_is_accepted` cobre o limite com `max_hosts` explícito (10) e `MAX+1` rejeitado no default, mas **não** cobre exatamente `MAX_DISCOVERY_HOSTS` (1024) aceito no limite default. | **P4/Informativo (força de teste)** | Alta | §3.3; lacuna coberta por mim em §4 REV-001 |
| VAL2-004 | `CYCLE_002.md` §5 "Segurança" e §6 "Limitações" foram escritos antes das correções e não mencionam o teto de 300 s (§5 ainda diz apenas "timeout finito positivo" como entrada validada). §8 cobre o achado corretamente; a seção 5 ficou defasada. | **P4/Informativo (doc do ciclo)** | Alta (lido, L88-98) | §9 |
| VAL2-005 | Árvore de arquitetura do README omite `CLI/banner.py` e os novos `CLI/__init__.py`, `discovery/__init__.py`, `fingerprint/__init__.py`. | **P4/Informativo** | Alta | §6 REV-004 |

**Nenhum achado P0-P3 novo.** Nenhum bug funcional introduzido pelas correções. Nenhum item requer intervenção humana.

---

## 7. Correções incompletas

Nenhuma. As quatro correções estão completas em relação aos critérios declarados em `REVIEW_CYCLE_002.md` e `SECURITY_REVIEW_CYCLE_002.md`:

- **REV-001** — o limite passou a valer para hostnames; a redação do README ("até 1024 endereços" para `target`) agora descreve comportamento implementado. Nenhuma ação restante.
- **REV-003** — resumo presente nos três caminhos de saída; a extração para `_print_discovery_summary` elimina a duplicação que causaria recorrência do sintoma. Nenhuma ação restante.
- **REV-004** — os três comportamentos (dedup, normalização, limite em hostnames) estão documentados e verificados contra o código. Nenhuma ação restante.
- **SEC2-001** — teto implementado, testado, documentado e com escopo deliberadamente restrito ao `discover`, preservando o contrato dos demais comandos. Nenhuma ação restante.

**Fora do escopo deste incremento (herdado, não bloqueia):** REV-002 (`0.0.0.0` tratado como alcançável — comportamento pré-existente do scan, mantido inalterado e corretamente registrado em `CYCLE_002.md` §8) e VAL-006 (política de `NETWORK_SCANNER_DB_PATH`, decisão humana pendente desde o Ciclo 001).

---

## 8. Aderência ao processo declarado em `CYCLE_002.md` §8

| Declaração de `CYCLE_002.md` §8 | Verificação independente | Estado |
|---|---|---|
| "`expand_target` compara o total resolvido com `max_hosts` antes de devolver" | lido no fonte (L81-87) + reproduzido com 1025/1024 | **Confere** |
| Testes `test_hostname_above_the_limit_is_rejected`, `test_hostname_at_the_limit_is_accepted` | ambos executam e passam | **Confere** |
| "`_print_discovery_summary` usada nos três caminhos de saída" | `grep -n` → 4 linhas (def + 3 usos); reproduzidos os 3 | **Confere** |
| "`test_file_descriptor_exhaustion_has_actionable_error` (resumo parcial 0/2)" + `test_file_descriptor_exhaustion_while_submitting_also_summarizes` | ambos executam e passam; asserts conferidos no fonte | **Confere** |
| "`MAX_DISCOVERY_TIMEOUT = 300` e `_discovery_timeout` restrito ao subcomando `discover`" | fonte + execução (scan e comunicação sem teto) | **Confere** |
| Testes `test_discover_rejects_timeout_above_the_cap`, `test_discover_accepts_timeout_at_the_cap` | ambos executam e passam | **Confere** |
| "Ran 181 tests in 3.627s ... OK" | **Ran 181 tests ... OK** (3.600s / 3.719s / 3.735s / 3.665s) | **Confere** |
| `discover 127.0.0.1 --timeout 301` → "timeout must be at most 300 seconds"; exit 2 | reproduzido **literalmente** idêntico | **Confere** |
| `discover 127.0.0.1 --timeout 300 --ports 9 -v` aceito, exit 0 | reproduzido | **Confere** |
| `ulimit -n 16; discover 192.0.2.0/28 --concurrency 16 -v` → msg + `0 host(s) up out of 14 scanned`; exit 1 | reproduzido (com `--ports 9 --timeout 1`) idêntico | **Confere** |
| "Escopo do teto: apenas o `discover`" | confirmado por execução e por `--help` de todos os subcomandos | **Confere** |
| REV-002 "não foi alterado" | `discover 0.0.0.0` ainda reporta `up` | **Confere** |

**Documentação desatualizada apontada:** `CYCLE_002.md` §5 ("Entradas validadas: ... timeout finito positivo") e §6 (Limitações) não refletem o teto de 300 s introduzido depois; apenas §8 o descreve. Isso é VAL2-004 (informativo) — o dado correto existe no documento, apenas disperso.

---

## 9. Limitações desta validação

- **SAST não executada** (Bandit/Semgrep/Gitleaks/pip-audit indisponíveis no ambiente, como registrado pelo Security Auditor). A análise de segurança das correções foi manual + dinâmica. Projeto é stdlib-only; varredura de dependências = N/A.
- Cenários de rede externa limitados a `192.0.2.0/28` / `192.0.2.1` (TEST-NET-1, RFC 5737, descarte) e loopback `127.0.0.1`; nenhum host de terceiros foi sondado.
- O teste de EMFILE por submissão foi reproduzido com **mock em processo** (o único meio de injetar a falha em `executor.submit` de forma determinística); o caminho de worker foi reproduzido **realmente** com `ulimit -n 16`.
- A verificação de "nenhum teste depende da Internet" foi feita por inspeção + tempo de execução (3,6 s para 181 testes, com listeners apenas em loopback e mocks de `resolve_ipv4`), não por isolamento de rede do host.
- A baseline de 144 testes foi medida em **cópia** do repositório (`/tmp/opencode/validator-evo002-baseline`, checkout de `229c111` na cópia); o repositório original não sofreu checkout, reset, stash ou limpeza.

---

## 10. Conclusão geral

O incremento EVO-002, na ponta `cff3b46` do branch `evolution/cycle-002`, tem suas **quatro correções pós-revisão validadas independentemente com evidência executada**:

- **REV-001 PASSED** — o limite de 1024 hosts passa a valer para hostnames (1025 rejeitado / 1024 aceito, confirmado por mim), o caminho CIDR mantém o guard antes de materializar (rejeições em <0,11 ms) e o erro mapeia para exit 2.
- **REV-003 PASSED** — EMFILE real (`ulimit -n 16`) produz mensagem acionável + resumo parcial + exit 1 + 0 tracebacks; o caminho de submissão foi reproduzido por mock e o caminho de worker com host já `up` produz `1 host(s) up out of 2 scanned`. `OSError` genérico não é engolido.
- **REV-004 PASSED** — dedup de `--ports`, normalização de CIDR e limite aplicado a hostnames estão documentados no README e **verificados contra o código**; nenhuma outra afirmação do README sobre `discover` contradiz a implementação.
- **SEC2-001 PASSED** — `--timeout 301` rejeitado (exit 2, mensagem de teto 300, sem traceback), `--timeout 300` aceito (exit 0), escopo restrito ao `discover` (scan e comunicação preservados, verificado por `--help` e execução), valor de 300 s alinhado à recomendação do auditor e documentado em três lugares.

A suíte de regressão roda **verde e reproduzível: 181 testes OK** em quatro execuções consecutivas, contra um baseline medido de **144 testes OK** em `229c111` — delta de **+37 testes**, nenhum removido ou enfraquecido (o diff de `tests/test_hosts.py` é puramente aditivo; o teste EMFILE pré-existente foi reforçado com asserts novos). `main` permanece em `06e63aa`, o diff não toca `docs/` nem `AGENTS.md`, e o working tree dos arquivos rastreados é idêntico ao HEAD validado.

**Veredicto final das correções do ciclo: PASSED.** Nenhuma regressão funcional, nenhum achado novo P0-P3, nenhum bloqueador de merge e nenhuma necessidade de intervenção humana para este incremento. As observações VAL2-001 a VAL2-005 são informativas (precisão do denominador do resumo em abortos, força de teste e documentação) e podem ser endereçadas como follow-ups de baixa prioridade no próximo ciclo.

---
*Relatório gerado pelo QA Validator independente, em modo somente leitura sobre código, testes e README. Nenhum arquivo fora de `docs/evolution/VALIDATION_CYCLE_002.md` foi criado ou modificado no repositório. Temporários de validação em `/tmp/opencode` foram removidos.*
