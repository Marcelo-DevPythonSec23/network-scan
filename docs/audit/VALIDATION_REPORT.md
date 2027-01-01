# VALIDATION_REPORT.md — Validação independente (ciclo 001 — Network Scanner)

**Projeto:** Network Scanner (`/home/marcelo/projetos/scan`)
**Validador:** QA Validator (independente) — **modo somente leitura em código de produção**
**Branch validada:** `audit/fix-cycle-001` — HEAD `e22d86e`
**Base:** `main` — `06e63aa`
**Data:** 2026-12-01
**Ambiente:** Linux x86_64, `python3` (3.10+), árvore de trabalho limpa; nenhum checkout/reset/stash executado
**Escrita do validador:** apenas este arquivo (`docs/audit/VALIDATION_REPORT.md`)

> Nenhuma declaração do `FIX_REPORT.md` foi tratada como prova. Cada estado abaixo tem
> evidência executada neste relatório. Onde não foi possível reproduzir, está registrado
> como tal.

---

## 1. Veredito geral

**PARTIALLY_PASSED** — 8 de 9 itens **PASSED**; 1 item **PARTIALLY_PASSED** (SEC-008);
0 FAILED; 0 NEEDS_HUMAN_REVIEW para aceite, com 3 pontos recomendados para decisão humana.

| # | Item original | Severidade | Estado | Evidência (comando/teste) |
|---|---|---|---|---|
| 1 | SEC-001 — `..` em `NETWORK_SCANNER_DB_PATH` | P1 | **PASSED** | `ValueError` antes de qualquer I/O; arquivo não criado; override normal OK |
| 2 | SEC-002 — banco criado 0644 | P2 | **PASSED** | `mode octal: 0o600` (override) e `0o600` (path padrão em HOME limpa) |
| 3 | SEC-003 — redirects IANA | P2 | **PASSED** | handler instalado no opener; rejeição via `http_error_302` real; teste `-v` ok |
| 4 | SEC-004 — bind não-loopback sem aviso | P2 | **PASSED** | processo real com `0.0.0.0` avisa; `127.0.0.1` não avisa |
| 5 | SEC-005 — help `--source-port` | P3 | **PASSED** | help de `connect` e `udp-connect`; parsing inalterado |
| 6 | SEC-006 — amplificação UDP no README | P3 | **PASSED** | `README.md:265-268`; teste documental ok |
| 7 | SEC-008 — EMFILE/ENFILE | P3 | **PARTIALLY_PASSED** | paths mockados OK, **mas o caminho real (probe) continua sem a mensagem** — ver §5.7 |
| 8 | QA-001 — SIGINT atrasado | P2 | **PASSED** | medição independente: **0.002 s**, exit 130, em mocked e em socket real |
| 9 | QA-003 — ponto final de FQDN | P3 | **PASSED** | `example.com.` → `example.com`; `10.0.0.1.` segue rejeitado |

**Contagem por estado:** PASSED=8 · PARTIALLY_PASSED=1 · FAILED=0 · NEEDS_HUMAN_REVIEW=0

**Testes:** suíte completa **128 testes, OK** (baseline reproduzida em `main`: **115 testes, OK**).
Nenhum teste novo reprovado; nenhum teste removido (1 renomeado e fortalecido).

**Regressões:** nenhuma detectada. **Novos problemas:** VAL-001 … VAL-005 (§7), dos quais
VAL-001 é o motivo do veredito parcial.

**Intervenção humana recomendada (não bloqueante):** (a) política de confinamento do
`NETWORK_SCANNER_DB_PATH` (VAL-003); (b) manutenção de bancos pré-existentes em 0644
(VAL-004); (c) revisão do `os._exit(130)` no caminho de interrupção (decisão consciente do
fixer, validada como eficaz).

---

## 2. Estado do Git (evidência)

```
$ git branch -v
* audit/fix-cycle-001 e22d86e fix(cli): normalize trailing-dot hostnames [AUDIT-001 item 9]
  main                06e63aa feat: Network Scanner CLI with TCP/UDP discovery, raw communication sessions and complete test suite

$ git status --short
?? AGENTS.md
?? docs/

$ git rev-parse main
06e63aa66cdbe8968de9527ddbe1b40497769ca9     # main intacta, não tocada

$ git log --oneline 06e63aa..e22d86e
e22d86e fix(cli): normalize trailing-dot hostnames [AUDIT-001 item 9]
6705339 fix(cli): exit immediately on scan interruption [AUDIT-001 item 8]
9f9437a fix(cli): report file-descriptor exhaustion with actionable guidance [AUDIT-001 item 7]
f87597a docs(security): warn about UDP amplification risks [AUDIT-001 item 6]
8cb4c8f docs(cli): explain privileged source port requirements [AUDIT-001 item 5]
eddd55a fix(security): warn before non-loopback listener binds [AUDIT-001 item 4]
954f8f2 fix(security): restrict IANA redirects to the same origin [AUDIT-001 item 3]
61ff084 fix(security): create database with owner-only permissions [AUDIT-001 item 2]
d31fc49 fix(security): reject parent components in database override [AUDIT-001 item 1]

$ git log --oneline 06e63aa..e22d86e --name-only | grep -c "docs/"
0        # nenhum commit toca docs/audit/ (conforme regra)
```

`git diff main...audit/fix-cycle-001 --stat` → 8 arquivos, 414 inserções, 58 remoções:
`CLI/parser.py`, `README.md`, `knowledge/api.py`, `knowledge/database.py`, `main.py`,
`tests/test_knowledge.py`, `tests/test_scanners.py`, `tests/test_targets.py`.
`git diff main...audit/fix-cycle-001 --check` → **sem erros** (exit 0).

**Escopo:** dentro dos 9 itens aprovados. Nenhum arquivo de produção fora do lote
(`discovery/`, `network/`, `fingerprint/` intactos).

---

## 3. Suíte de testes (contagem REAL)

```
$ python3 -m unittest discover -s tests
....................................................................................................................SIGINT shutdown measured in 0.002s
...ERROR: port knowledge update failed: download failed
.........
----------------------------------------------------------------------
Ran 128 tests in 0.718s

OK
```

Executada 3× (0.791 s / 0.718 s / 0.718 s) — **sempre OK, 128 testes**. A linha
`ERROR: port knowledge update failed: download failed` é saída de logging do teste
negativo `test_targets.MainTargetFlowTests.test_update_knowledge_failure_prints_error_and_returns_2`;
não é falha (resultado final `OK`).

**Baseline reproduzida independentemente** (cópia limpa de `main` via
`git archive main | tar -x -C /tmp/opencode/baseline_main`):

```
$ cd /tmp/opencode/baseline_main && python3 -m unittest discover -s tests
Ran 115 tests in 0.450s
OK
```

**Comparativo de nomes de teste (remoção/enfraquecimento):**
baseline 116 `def test_`, branch 129 `def test_`;
`comm -23` (removidos) → apenas `test_scan_ctrl_c_returns_130_without_traceback`, que foi
**renomeado** para `test_scan_ctrl_c_exits_130_without_traceback` porque a semântica mudou
(`main()` não *retorna* mais 130; chama `os._exit(130)`). O teste novo é **mais forte**:
além de `"scan interrupted"` e ausência de `Traceback`, afirma `SystemExit(130)` e
`os._exit` chamado uma única vez com 130. Os 14 testes novos estão todos listados em §8.
O nome duplicado `test_repository_rejects_unsupported_protocol` (2 definições → 1 coletado)
**já existia em `main`** e não foi introduzido pelo fixer.

---

## 4. Verificações dinâmicas consolidadas (comandos e saídas reais)

### 4.1 SEC-001 — rejeição de `..` (P1)

```
$ NETWORK_SCANNER_DB_PATH=/tmp/opencode/v/../evil.sqlite3 python3 -c "
from knowledge.database import default_database_path, KnowledgeDatabase
..."
ValueError: NETWORK_SCANNER_DB_PATH must not contain '..' path components
Connect ValueError: NETWORK_SCANNER_DB_PATH must not contain '..' path components

$ ls /tmp/opencode/ | grep evil
(sem saída — arquivo NÃO criado)

$ NETWORK_SCANNER_DB_PATH=/tmp/opencode/v/../../evil2.sqlite3 python3 -c "..."
ValueError: NETWORK_SCANNER_DB_PATH must not contain '..' path components
$ ls /tmp/opencode/evil2.sqlite3
ls: não foi possível acessar ...: Arquivo ou diretório inexistente

$ NETWORK_SCANNER_DB_PATH=/tmp/opencode/ok/knowledge.sqlite3 python3 -c "..."
resolved: /tmp/opencode/ok/knowledge.sqlite3
opened OK: /tmp/opencode/ok/knowledge.sqlite3
```

Testes: `tests.test_knowledge.DatabasePathTests.test_environment_override_rejects_parent_components_without_creating_files` → **ok**;
`test_environment_override_accepts_absolute_and_relative_paths` → **ok**.

### 4.2 SEC-002 — permissões 0600 (P2)

```
$ umask
0002
$ NETWORK_SCANNER_DB_PATH=/tmp/opencode/sec2_<ts>/knowledge.sqlite3 python3 -c "...KnowledgeDatabase()..."
created
$ ls -l
-rw------- 1 marcelo marcelo 28672 ... knowledge.sqlite3
$ python3 -c "... stat.S_IMODE ..."
mode octal: 0o600
is 0o600: True

# path padrão (HOME limpa) — prova adicional:
$ HOME=/tmp/opencode/hometest3 python3 main.py 127.0.0.1 --profile default --mode tcp --timeout 1
-rw------- 1 marcelo marcelo 28672 ... /tmp/opencode/hometest3/.network-scanner/knowledge.sqlite3
default-path new DB mode: 0o600 | is 0o600: True

# limite conhecido (registrado): banco pré-existente NÃO é migrado
$ python3 -c "os.chmod(..., 0o644)" ; abre com KnowledgeDatabase
before: 0o644 / after: 0o644
$ ls -l --time-style=long-iso ~/.network-scanner/knowledge.sqlite3
-rw-r--r-- ... 2026-10-01 16:03 ...   (0644, criado pelo código ANTES da correção)
```

Teste: `test_new_database_file_has_owner_only_permissions` → **ok**.

### 4.3 SEC-003 — redirects IANA (P2)

Inspeção do mecanismo (`knowledge/api.py`): `build_opener(_IanaRedirectHandler())` em vez de
`urlopen`; `_IanaRedirectHandler.redirect_request` resolve relativos com `urljoin` e chama
`_validate_iana_origin(..., redirect=True)` **antes** de delegar ao `urllib`; a URL final
(`response.geturl()`) é validada após a resposta.

Verificação dinâmica pelo caminho real do urllib (`http_error_302`, cabeçalho `Location`):

```
$ python3 - <<'PY'   (handler = _IanaRedirectHandler(); req = Request(IANA_CSV_URL))
[cross-scheme                ] 'http://localhost/redirected'          -> REJECTED
[cross-host http             ] 'http://attacker.example/x'            -> REJECTED
[cross-host https            ] 'https://malicious.example/redirected' -> REJECTED
[file scheme                 ] 'file:///etc/passwd'                   -> REJECTED (HTTPError urllib)
[suffix-host                 ] 'https://www.iana.org.evil.com/x'      -> REJECTED
[protocol-relative cross-host] '//evil.example/x'                      -> REJECTED
[same-origin relative        ] '/assignments/updated.csv'             -> FOLLOWED
[same-origin absolute        ] 'https://www.iana.org/abs/path.csv'     -> FOLLOWED
[uppercase scheme/host       ] 'HTTPS://WWW.IANA.ORG/x'               -> FOLLOWED
[userinfo on iana            ] 'https://user:pass@www.iana.org/x'     -> FOLLOWED

$ urllib.request.build_opener(_IanaRedirectHandler())
handlers com redirect_request: ['_IanaRedirectHandler']
HTTPRedirectHandler padrão removido do opener: True
```

Testes: `test_fetch_rejects_cross_origin_redirects` → **ok**;
`test_redirect_handler_rejects_cross_origin_and_accepts_same_host` → **ok**;
os 6 testes pré-existentes de parsing/limites/tempo continuam **ok**.

### 4.4 SEC-004 — aviso de bind não-loopback (P2)

```
$ timeout 3 python3 main.py listen 39998 --bind-address 0.0.0.0 --timeout 2 2>&1 | grep -i warning
warning: binding to a non-loopback address exposes this listener to the network
grep-exit=0

$ timeout 3 python3 main.py listen 39999 --bind-address 127.0.0.1 --timeout 2 2>&1 | grep -i warning
loopback grep-exit=1     # 1 = nenhum aviso (esperado)

$ timeout 3 python3 main.py udp-listen 40001 --bind-address 0.0.0.0 --timeout 2 2>&1 | grep -iE "warning|UDP listener"
warning: binding to a non-loopback address exposes this listener to the network
UDP listener on 0.0.0.0:40001
```

Teste: `test_non_loopback_listeners_warn_before_binding` → **ok** (afirma o conteúdo de
`stderr` **no instante do bind**, para TCP e UDP).

### 4.5 SEC-005 — help de `--source-port` (P3)

```
$ python3 main.py connect --help | sed -n '/--source-port/,+2p'
  --source-port SOURCE_PORT
                        local source port (ports 1-1023 require root or
                        CAP_NET_BIND_SERVICE)
$ python3 main.py udp-connect --help | sed -n '/--source-port/,+2p'
  (idêntico)

$ parse_args(['connect','example.com','80','--source-port',v])
0 -> 0 | 80 -> 80 | 65535 -> 65535 | -1 -> rejected | 65536 -> rejected | abc -> rejected
```

Comportamento de parsing inalterado; apenas texto de ajuda. Teste:
`test_source_port_help_mentions_privileged_port_requirement` → **ok**.

### 4.6 SEC-006 — nota de amplificação UDP (P3)

```
$ grep -n -i -B2 -A4 amplif README.md
265:- Probes UDP em portas de amplificadores conhecidos, como DNS, NTP e memcached,
266-  podem gerar respostas e um volume de tráfego desproporcional ao datagrama enviado
267:  (amplificação). Execute esses probes somente contra alvos e portas
268-  dentro de um escopo explicitamente autorizado.
```

Teste: `test_readme_warns_about_udp_amplification_and_authorized_scope` → **ok**.

### 4.7 QA-001 — SIGINT (P2) — **medição independente**

Cenário mockado (probe dormindo 30 s), mesmo desenho do teste do fixer, executado por mim:

```
marker: probe-started
elapsed=0.002s  exit=130
stderr: probe-started

scan interrupted
```

Cenário **real, sem mock** — reprodução literal do cenário original do `QA_ANALYSIS.md`
(„scan de 192.0.2.1 com `--timeout 6`; SIGINT em t=1.0s“):

```
$ python3 - <<'PY'   (Popen main.py 192.0.2.1 -p 443 -m tcp --timeout 6 --concurrency 1)
[real socket scenario] elapsed=0.002s exit=130
stdout: (vazio — nenhum resultado completado antes da interrupção)
stderr: scan interrupted
```

Baseline do achado: **6.23 s**. Com a correção: **0.002 s** (< requisito de 1 s).
Estabilidade: 3 execuções do teste → `SIGINT shutdown measured in 0.002s` / **OK** em todas.
Testes: `test_sigint_exits_promptly_with_slow_probe` → **ok**;
`test_scan_ctrl_c_exits_130_without_traceback` → **ok**.

Mecanismo (causa raiz verificada em `main.py:65-80` e `main.py:262-272`): o
`with ThreadPoolExecutor(...)` (que fazia `shutdown(wait=True)` em `__exit__`) foi
substituído por `try/finally` com `shutdown(wait=False, cancel_futures=True)`; o handler de
`KeyboardInterrupt` imprime com `flush=True` e chama `os._exit(130)`, que evita o join do
`atexit` (`concurrent.futures.thread._python_exit`). O `os._exit` está restrito ao caminho
de interrupção do scan — `update_knowledge()` e `_run_communication()` mantêm retornos
normais (verificado por leitura do fluxo em `main.py:169-272`).

### 4.8 QA-003 — normalização de FQDN (P3)

```
$ python3 -c "from CLI.parser import parse_args; ..."
'example.com.'  -> 'example.com'
'example.com'   -> 'example.com'
'EXAMPLE.com.'  -> 'EXAMPLE.com'
'a.b.c.'        -> 'a.b.c'
'127.0.0.1'     -> '127.0.0.1'
'10.0.0.1.'     -> SystemExit 2 (rejeitado, decisão documentada)

Casos de borda (sem regressão):
'.' -> REJECTED | '..' -> REJECTED | 'example.com..' -> REJECTED | 'a.' -> 'a'
```

Testes: `test_trailing_dot_hostname_is_normalized` → **ok**;
`test_trailing_dot_ipv4_remains_rejected` → **ok**.

---

## 5. Detalhamento por item (critério de aceitação × verificação × resultado)

### 5.1 SEC-001 — PASSED

- **Critério (MASTER_REPORT §7.3 #1):** caminho com componente `..` rejeitado com erro
  claro e não cria arquivo; override normal (absoluto/relativo sem `..`) continua funcionando.
- **Verificação:** execução dinâmica das duas formas de travessia (§4.1); `ls` confirmando
  inexistência; override absoluto normal abrindo o banco; 2 testes de regressão ok.
- **Causa raiz:** corrigida em `knowledge/database.py:16-25` — a validação lexical das três
  formas (crua, expandida, `normpath`) ocorre **antes** de qualquer `mkdir`/conexão, portanto
  antes de qualquer efeito no sistema de arquivos.
- **Resultado:** **PASSED**.
- **Ressalva (VAL-003):** a correção é lexical — caminhos **absolutos sem `..`** (ex.
  `~/.ssh/authorized_keys`) continuam aceitos, e não há confinamento por diretório-base nem
  defesa contra symlinks. Isso atende ao critério aprovado, mas não à recomendação mais
  forte do `SECURITY_AUDIT.md:69` (“restrinja o caminho resolvido a um diretório seguro”).
  Decisão de interface que exige humano.

### 5.2 SEC-002 — PASSED

- **Critério:** arquivo do banco criado com modo `0o600`; teste asserta `stat`.
- **Verificação:** `0o600` no path de override com `umask 0002` (§4.2) e no path padrão com
  `HOME` limpa; teste com `stat.S_IMODE` ok.
- **Causa raiz:** `os.open(path, O_RDWR|O_CREAT, 0o600)` antes de `sqlite3.connect`
  (`knowledge/database.py:39-42`) — o arquivo nasce restrito, independentemente da umask.
- **Resultado:** **PASSED**.
- **Ressalva (VAL-004):** bancos pré-existentes não são migrados. Evidência: o banco padrão
  deste ambiente está em `0644` desde 2026-10-01 (código anterior).

### 5.3 SEC-003 — PASSED

- **Critério:** redirecionamento para host/esquema diferente de `https://www.iana.org`
  rejeitado; teste com mock de redirect.
- **Verificação:** inspeção do opener (handler instalado, `HTTPRedirectHandler` padrão
  removido), rejeição pelo caminho real do urllib (`http_error_302`) para http, host
  estrangeiro, host-sufixo, protocol-relative e `file://`; aceitação de relativos e absolutos
  do mesmo host; validação da URL final; 2 testes ok.
- **Causa raiz:** endereçada — o `urlopen` (que seguia redirects sem validação) foi
  substituído por `build_opener` com handler dedicado, e a validação ocorre tanto **antes**
  do redirect quanto **depois**, na URL final.
- **Resultado:** **PASSED**.
- **Ressalva (VAL-002):** a comparação de origem ignora a porta
  (`https://www.iana.org:8443/x` é seguido). O host continua sendo `www.iana.org`, portanto o
  risco é baixo, mas a origem estrita (RFC 6454) inclui porta.

### 5.4 SEC-004 — PASSED

- **Critério:** bind em endereço não-loopback imprime aviso em stderr; teste asserta aviso.
- **Verificação:** processos reais com `0.0.0.0` (aviso presente) e `127.0.0.1` (aviso
  ausente — `grep` exit 1), em `listen` e `udp-listen`; teste que captura `stderr` no
  instante do bind.
- **Causa raiz:** `main.py:101-108` classifica o endereço já validado com
  `ipaddress.IPv4Address(...).is_loopback` e avisa antes de chamar a factory do listener.
- **Resultado:** **PASSED**.

### 5.5 SEC-005 — PASSED

- **Critério:** help text menciona portas 1–1023 exigem privilégio; parser inalterado.
- **Verificação:** help das duas subcomandos aplicáveis; parsing de `--source-port` com
  valores válidos e inválidos inalterado.
- **Resultado:** **PASSED**.

### 5.6 SEC-006 — PASSED

- **Critério:** nota explícita na seção de limitações.
- **Verificação:** `README.md:265-268` (adverte amplificação e exige escopo autorizado);
  teste documental ok. Nenhum payload/ comportamento novo.
- **Resultado:** **PASSED**.

### 5.7 SEC-008 — PARTIALLY_PASSED

- **Critério:** `OSError` EMFILE/ENFILE no scan gera mensagem clara sugerindo reduzir
  `--concurrency`; sem traceback.
- **O que foi corrigido e verificado:** `main.py:38-41` (mensagem), `main.py:236-240`
  (resultado de worker com `errno` EMFILE/ENFILE → status 1, mensagem, sem traceback) e
  `main.py:252-256` (exceção do fluxo do executor → re-raise se não for EMFILE/ENFILE).
  Teste `test_descriptor_exhaustion_has_actionable_error_without_traceback` cobre as 4
  combinações (EMFILE/ENFILE × worker/submission) → **ok**;
  `test_other_oserror_during_scan_is_not_silenced` (EACCES propaga) → **ok**.
- **O que NÃO foi corrigido (causa raiz real):** `discovery/tcp.py:33-39` e
  `discovery/udp.py:44-50` convertem **qualquer** `OSError` — incluindo EMFILE/ENFILE — em
  `ScanResult(..., reason="socket_error")`. Na execução real, o esgotamento de descritores
  acontece exatamente aí (em `socket.create_connection`), dentro da thread do worker, e
  **nunca sai como exceção** para `main()`. Reproduzido ao vivo:

```
$ bash -c 'ulimit -n 10; timeout 60 python3 main.py 192.0.2.1 --profile default --mode tcp --concurrency 10 --timeout 3 -v'
  reason: socket_error
  detail: OSError: [Errno 24] Too many open files
  reason: socket_error
  detail: OSError: [Errno 24] Too many open files
  ...
---- exit=0 ----
```

  Nenhuma ocorrência de `too many open files ... reduce --concurrency ... (ulimit -n)`;
  **exit 0** (sucesso aparente) e 3 portas com `reason: timeout`/`socket_error`
  intercalados. O mesmo ocorre com `ulimit -n 12` e `ulimit -n 8`.
- **Conclusão:** o critério é atendido para os caminhos testados (worker-outcome e
  submission), mas **não** para o cenário descrito no próprio `SECURITY_AUDIT.md:177`
  (“each worker creates a socket … causing `OSError: Too many open files`”). O caminho
  novo em `main.py` é efetivamente inalcançável pelos probes atuais. Falta tratar a causa
  raiz: classificar EMFILE/ENFILE em `discovery/tcp.py` e `discovery/udp.py` (ou propagá-los)
  e refletir isso no status de saída. Sem traceback — esse lado do critério é atendido.
- **Resultado:** **PARTIALLY_PASSED**.

### 5.8 QA-001 — PASSED

- **Critério:** SIGINT encerra em < 1 s (medido em teste de regressão); exit 130 preservado.
- **Verificação:** medição independente em dois cenários (§4.7): **0.002 s**, exit **130**,
  `scan interrupted` em stderr, sem `Traceback`; teste estável em 3 execuções.
- **Causa raiz:** ambas as esperas foram removidas (context manager `with` → `shutdown(wait=False)`;
  `atexit` → `os._exit(130)`).
- **Resultado:** **PASSED**.

### 5.9 QA-003 — PASSED

- **Critério:** `exemplo.com.` e `exemplo.com` produzem o mesmo target normalizado; teste.
- **Verificação:** §4.8 — equivalência confirmada; casos de borda sem regressão; 2 testes ok.
- Nota: a decisão de manter `10.0.0.1.` rejeitado está documentada no `FIX_REPORT.md` e é
  coerente com a validação estrita de endereços numéricos; não viola o critério aprovado.
- **Resultado:** **PASSED**.

---

## 6. Testes executados

| Comando | Resultado |
|---|---|
| `python3 -m unittest discover -s tests` (3×) | **Ran 128 tests — OK** (0.791 s / 0.718 s / 0.718 s) |
| `python3 -m unittest discover -s tests` em cópia de `main` | **Ran 115 tests — OK** (0.450 s) |
| `python3 -m unittest tests.test_knowledge -v` | **Ran 23 tests — OK** |
| `python3 -m unittest tests.test_scanners -v` | **Ran 31 tests — OK** |
| `python3 -m unittest tests.test_targets -v` (7 testes nomeados, SEC-001/002, SEC-003, SEC-004, SEC-007, QA-001, QA-003) | **Ran 7 tests — OK**, incluindo `SIGINT shutdown measured in 0.002s` |
| `python3 main.py listen/udp-listen --bind-address 0.0.0.0/127.0.0.1` | comportamento conforme §4.4 |

**Não executado:** varredura de hosts externos (fora de escopo e sem autorização). As
medições de SIGINT usaram `192.0.2.1` (TEST-NET-1, não roteável) e probes mockados,
conforme a prática do próprio `QA_ANALYSIS.md`. A reprodução real de EMFILE usou apenas
redução local de `ulimit` em sub-shell — nenhum limite do sistema foi alterado.

---

## 7. Regressões e novos problemas

**Regressões:** nenhuma. A suíte completa passa; os 115 nomes de teste da baseline
continuam presentes (1 renomeado e fortalecido como descrito em §3); `git diff --check` limpo;
nenhum arquivo fora do escopo alterado.

### Achados novos do validador

| ID | Severidade | Descrição | Status |
|---|---|---|---|
| **VAL-001** | P2 | **SEC-008 incompleto:** `discovery/tcp.py:33-39` e `discovery/udp.py:44-50` convertem EMFILE/ENFILE em `ScanResult(reason="socket_error")`, de modo que a mensagem acionável de `main.py` é inalcançável no cenário real. Reproduzido com `ulimit -n 10`: saída por porta com `OSError: [Errno 24]`, **exit 0**, sem a mensagem. Corrigir a causa raiz (classificar/propagar EMFILE nos probes) e ajustar o teste para exercitar o caminho real. | Aberto — motivo do veredito parcial |
| **VAL-002** | P3 | SEC-003: a validação de origem ignora a porta (`https://www.iana.org:8443/x` é seguido). Incluir `parsed.port` na comparação de origem. | Aberto — comportamento aceitável, host permanece `www.iana.org` |
| **VAL-003** | P2 | SEC-001: proteção lexical apenas. Caminhos absolutos sem `..` (ex.: `~/.ssh/authorized_keys`) seguem aceitos; não há confinamento por diretório-base. A decisão de interface documentada no `FIX_REPORT.md:99-100` reduz o alcance em relação à recomendação do `SECURITY_AUDIT.md:69`. **Requer decisão humana** antes de uso multi-usuário/CI. | Aberto — documentado pelo fixer |
| **VAL-004** | P3 | SEC-002: bancos pré-existentes não são migrados. O banco padrão deste ambiente está em `0644` desde 2026-10-01; a exposição persiste até o banco ser recriado. | Aberto — limitação conhecida |
| **VAL-005** | P3 | No caminho EMFILE que retorna `1`, `_run_probe_jobs` é abandonado e as threads não-daemon restantes recebem join no `_python_exit` do `concurrent.futures`: o processo pode permanecer até `--timeout` após imprimir o erro. Evidência por experimento genérico equivalente: `main()` retornou em 0.028 s, mas o processo só saiu em **8.06 s** (worker de 8 s); com `os._exit`, saiu em 0.04 s. Impacto hoje é teórico porque o caminho real é o de VAL-001. | Aberto — consistência com QA-001 |

**Pontos de correção incompleta:** SEC-008 (VAL-001) é a única correção incompleta do lote.
Os demais itens estão completos em relação aos critérios aprovados.

---

## 8. Testes novos (nomes reais)

`tests/test_knowledge.py` (5): `test_fetch_rejects_cross_origin_redirects`,
`test_redirect_handler_rejects_cross_origin_and_accepts_same_host`,
`test_environment_override_rejects_parent_components_without_creating_files`,
`test_environment_override_accepts_absolute_and_relative_paths`,
`test_new_database_file_has_owner_only_permissions`.

`tests/test_scanners.py` (2): `test_source_port_help_mentions_privileged_port_requirement`,
`test_readme_warns_about_udp_amplification_and_authorized_scope`.

`tests/test_targets.py` (7): `test_trailing_dot_hostname_is_normalized`,
`test_trailing_dot_ipv4_remains_rejected`,
`test_non_loopback_listeners_warn_before_binding`,
`test_descriptor_exhaustion_has_actionable_error_without_traceback`,
`test_other_oserror_during_scan_is_not_silenced`,
`test_sigint_exits_promptly_with_slow_probe`,
`test_scan_ctrl_c_exits_130_without_traceback` (substitui
`test_scan_ctrl_c_returns_130_without_traceback`).

Total: 14 novos − 1 renomeado = **13 testes líquidos** (115 → 128).

Qualidade dos testes: os testes de SEC-001/002/003/004/005/006/009 são substantivos e
afirmam comportamento real. Os testes de SEC-008 **mockam `main._run_probe_jobs`**, portanto
validam o handler, não o cenário (ver VAL-001). O teste de QA-001 usa subprocesso real com
SIGINT real e medição de tempo — adequado.

---

## 9. Conclusão geral

O lote de correções está **majoritariamente correto e bem testado**: a suíte passou de 115
para **128 testes, todos OK**, a baseline foi reproduzida de forma independente, nenhum teste
foi removido, nenhum arquivo fora do escopo aprovado foi alterado e os 9 commits respeitam a
governança (sem commits em `docs/audit/`, sem tocar em `main`).

Sete itens (SEC-001, SEC-002, SEC-003, SEC-004, SEC-005, SEC-006, QA-003) e QA-001 atendem
plenamente aos critérios de aceitação, com evidência executada e verificação da causa raiz.

**SEC-008 é a exceção:** o tratamento existe e passa nos testes, mas os probes convertem
EMFILE/ENFILE em `ScanResult(reason="socket_error")`, de modo que o cenário real auditado
continua produzindo saída por porta com o errno cru e **exit 0**, sem a mensagem acionável.
Isso é insuficiente para declarar o item resolvido — por isso o veredito geral
**PARTIALLY_PASSED** em vez de PASSED.

**Necessidade de intervenção humana:** não bloqueia o ciclo, mas três pontos devem ser
decididos por humano antes de promover a branch: (1) VAL-001/conserto do SEC-008 na causa
raiz; (2) VAL-003 — política de confinamento do `NETWORK_SCANNER_DB_PATH` (a proteção atual
é lexical e o achado P1 original tratava de escrita arbitrária); (3) VAL-004 — migração de
permissões de bancos pré-existentes. O uso de `os._exit(130)` foi validado como eficaz e
está corretamente escopado, mas merece a revisão humana que o próprio fixer solicitou.

---

## 10. Anexo — comandos principais reproduzidos

```bash
# estado
git branch -v; git status --short; git log --oneline 06e63aa..e22d86e
git diff main...audit/fix-cycle-001 --stat; git diff main...audit/fix-cycle-001 --check

# suíte
python3 -m unittest discover -s tests

# SEC-001 / SEC-002 / QA-003
NETWORK_SCANNER_DB_PATH=/tmp/opencode/v/../evil.sqlite3 python3 -c \
  "from knowledge.database import KnowledgeDatabase; KnowledgeDatabase()"
NETWORK_SCANNER_DB_PATH=/tmp/opencode/ok/knowledge.sqlite3 python3 -c \
  "from knowledge.database import KnowledgeDatabase; KnowledgeDatabase()"
HOME=/tmp/opencode/hometest3 python3 main.py 127.0.0.1 --profile default --mode tcp
python3 -c "from CLI.parser import parse_args; print(parse_args(['example.com.']).target)"

# SEC-003
python3 -c "import urllib.request, knowledge.api as a; h=a._IanaRedirectHandler(); \
  r=urllib.request.Request(a.IANA_CSV_URL); print(h.redirect_request(r,None,302,'Found',{},'http://localhost/'))"

# SEC-004
timeout 3 python3 main.py listen 39998 --bind-address 0.0.0.0 --timeout 2 2>&1 | grep -i warning

# SEC-005 / SEC-006
python3 main.py connect --help | sed -n '/--source-port/,+2p'; grep -n -i amplif README.md

# SEC-008 (reprodução real do cenário)
bash -c 'ulimit -n 10; python3 main.py 192.0.2.1 --profile default --mode tcp --concurrency 10 --timeout 3 -v'

# QA-001 (medição independente, socket real, --timeout 6, SIGINT em t=1s)
python3 - <<'PY'   # subprocess + send_signal(SIGINT) + communicate
...
elapsed=0.002s exit=130
PY
```

---

# REVALIDAÇÃO — CICLO 2

**Projeto:** Network Scanner (`/home/marcelo/projetos/scan`)
**Validador:** QA Validator (independente) — **modo somente leitura em código de produção**
**Branch validada:** `audit/fix-cycle-001` — HEAD **`7a7cd65`** (acima de `e22d86e`, ciclo 1)
**Base:** `main` — `06e63aa` (intacta, não tocada)
**Data:** 2026-12-01
**Ambiente:** Linux x86_64, `python3`, árvore de trabalho sem checkout/reset/stash
**Escopo desta revalidação:** exclusivamente o item VAL-001 / SEC-008 (EMFILE/ENFILE).
O conteúdo do ciclo 1 acima foi preservado sem alteração.

> Nenhuma declaração do `FIX_REPORT.md` foi tratada como prova. Todos os estados abaixo
> têm evidência executada neste relatório (comando + saída real).

---

## R1. Estado do Git (evidência)

```
$ git branch -v
* audit/fix-cycle-001 7a7cd65 fix(discovery): surface file-descriptor exhaustion instead of masking it as port state [AUDIT-001 item 7 ciclo 2]
  main                06e63aa feat: Network Scanner CLI with TCP/UDP discovery, raw communication sessions and complete test suite

$ git rev-parse main audit/fix-cycle-001
06e63aa66cdbe8968de9527ddbe1b40497769ca9     # main intacta
7a7cd6509d4c88b4aec844ca16e1a249f9f98f4a     # HEAD do ciclo 2

$ git status --short
?? AGENTS.md
?? docs/                                          # apenas untracked — worktree limpo

$ git show 7a7cd65 --stat
 discovery/tcp.py       |  20 ++++++-
 discovery/udp.py       |  16 +++++
 main.py                |   5 +-        # apenas docstring de _run_probe_jobs
 tests/test_scanners.py |  64 ++++++++++++++++++++++
 tests/test_targets.py  | 144 +++++++++++++++++++++++++++++++++++++++++
 5 files changed, 247 insertions(+), 2 deletions(-)

$ git log --oneline 06e63aa..7a7cd65 --name-only | grep -c "docs/"
0                                                 # nenhum commit toca docs/audit/
```

**Escopo do ciclo 2:** exatamente os 5 arquivos previstos para o item 7 —
`discovery/tcp.py`, `discovery/udp.py`, `main.py` (somente docstring), `tests/test_scanners.py`,
`tests/test_targets.py`. Nada além. Nenhum arquivo fora do lote, nenhum commit em `docs/`,
`main` preservada em `06e63aa`. `git diff main...audit/fix-cycle-001 --check` → **sem erros**
(exit 0).

---

## R2. Suíte de testes (contagem REAL)

```
$ python3 -m unittest discover -s tests
......................................................................SIGINT shutdown measured in 0.003s
...ERROR: port knowledge update failed: download failed
.........

Ran 138 tests in 3.089s

OK
```

**138 testes, OK** (execução única, reportada: 3.089 s). A linha
`ERROR: port knowledge update failed: download failed` é saída de logging do teste negativo
`test_update_knowledge_failure_prints_error_and_returns_2` (não é falha — resultado final `OK`).

**Comparativo de nomes de teste ciclo 1 → ciclo 2** (sem remoções):
`test_scanners.py` 31 → 36 defs (**0 removidos, 5 adicionados**); `test_targets.py` 34 → 39
defs (**0 removidos, 5 adicionados**). Nenhum teste removido ou enfraquecido; nenhum renomeado.
128 → 138 = **10 testes novos, todos verdes**.

---

## R3. VAL-001 / SEC-008 — RESOLVIDO

### Critério de aceitação (do ciclo 1)
`OSError` EMFILE/ENFILE no scan gera mensagem clara sugerindo reduzir `--concurrency`;
sem traceback; **no cenário real** — inclusive o caminho dos probes (`discovery/tcp.py`,
`discovery/udp.py`), não apenas nos caminhos mockados de `main.py`.

### Verificação 1 — reprodução real, sem mock, TCP

```
$ bash -c 'ulimit -n 10; cd /home/marcelo/projetos/scan && timeout 90 python3 main.py 192.0.2.1 --concurrency 8'
TCP_EXIT=1
--- STDERR ---
error: too many open files during scan; reduce --concurrency or increase the file descriptor limit (ulimit -n)
```

- `192.0.2.1` = TEST-NET-1 (descarte; nenhum host real contactado).
- **exit ≠ 0 (1)**, mensagem acionável em stderr, **zero** ocorrências de `socket_error` em
  stdout (`grep -c socket_error` → 0). Em `-v`, todas as portas relatadas mostram
  `reason: timeout` (observação honesta das probes que obtiveram socket antes do
  esgotamento) — **nenhuma** com `reason: socket_error` mascarando o errno. Sem `Traceback`
  (`grep -c Traceback` → 0).
- Determinismo: **3/3 execuções** com exit 1 e a mesma mensagem; **2/2** em modo UDP.

### Verificação 2 — reprodução real, sem mock, UDP

```
$ bash -c 'ulimit -n 10; cd /home/marcelo/projetos/scan && timeout 90 python3 main.py 192.0.2.1 --concurrency 8 --mode udp'
UDP_EXIT=1
--- STDERR ---
error: too many open files during scan; reduce --concurrency or increase the file descriptor limit (ulimit -n)
```

Idêntico: exit 1, mensagem acionável, `socket_error` ausente de stdout, UDP reporta
`open|filtered` (observação real do probe).

### Verificação 3 — causa raiz no código (`git show 7a7cd65`)

- `discovery/tcp.py:17,44-45`: `_FILE_DESCRIPTOR_ERRNOS = frozenset({errno.EMFILE, errno.ENFILE})`;
  no `except OSError`, `if exc.errno in _FILE_DESCRIPTOR_ERRNOS: raise` **antes** da conversão
  para `ScanResult(reason="socket_error")`. Demais `OSError` continuam convertidos (contrato preservado).
- `discovery/udp.py:17,56-57`: idêntico, cobrindo tanto a criação do socket quanto `send`.
- `main.py:233-246`: outcome de worker com `errno` EMFILE/ENFILE → imprime `_FILE_DESCRIPTOR_ERROR`
  e `return 1`; `main.py:263-267`: exceção do fluxo com EMFILE/ENFILE → imprime e `return 1`;
  **qualquer outro `OSError` → re-raise** (não silenciado).
- A mudança em `main.py` é apenas docstring — o handler do ciclo 1 está intacto e agora
  **alcançável**: é exatamente o que faltava em VAL-001.

### Verificação 4 — teste do fixer exercita o caminho real (não mockado)

`tests/test_targets.py` `test_descriptor_exhaustion_surfaces_actionable_error_under_real_fd_limit`
sobe um subprocesso com `preexec_fn=resource.setrlimit(RLIMIT_NOFILE, (10,10))` — EMFILE real,
sem mock — e asserta exit 1, as três partes da mensagem e ausência de `socket_error`/`Traceback`.

```
$ python3 -m unittest -v tests.test_targets.MainTargetFlowTests.test_descriptor_exhaustion_surfaces_actionable_error_under_real_fd_limit
Reproduce EMFILE for real (low RLIMIT_NOFILE, no mock). ... ok
Ran 1 test in 2.339s — OK
```

### Resultado

**VAL-001 / SEC-008: RESOLVIDO** — o sintoma relatado no ciclo 1 (exit 0, portas
`unknown/socket_error` mascarando `OSError: [Errno 24]`, mensagem inalcançável) foi reproduzido,
confirmado como corrigido na causa raiz e verificado dinamicamente pelo próprio validator em
TCP e UDP, sem mock, com determinismo.

---

## R4. Testes novos executados por nome (saída real)

```
$ python3 -m unittest tests.test_scanners.DescriptorExhaustionProbeTests -v
test_tcp_probe_reraises_descriptor_exhaustion ... ok
test_tcp_probe_keeps_reporting_other_socket_errors_as_port_state ... ok
test_udp_probe_reraises_descriptor_exhaustion_on_socket_creation ... ok
test_udp_probe_reraises_descriptor_exhaustion_during_send ... ok
test_udp_probe_keeps_reporting_other_socket_errors_as_port_state ... ok
Ran 5 tests in 0.005s — OK

$ python3 -m unittest -v tests.test_targets.MainTargetFlowTests.<4 nomes>
test_probe_jobs_yields_descriptor_exhaustion_from_real_worker ... ok
test_probe_jobs_lets_submission_descriptor_exhaustion_propagate ... ok
test_main_surfaces_worker_descriptor_exhaustion_from_real_probe ... ok
test_main_surfaces_submission_descriptor_exhaustion_from_generator ... ok
Ran 4 tests in 0.005s — OK
```

10 testes novos por nome + suíte completa 138 OK (§R2). Dupla cobertura positiva/negativa:
EMFILE/ENFILE re-lançados; demais OSError (ENETUNREACH, EHOSTUNREACH) ainda viram
`unknown`/`socket_error` — e EACCES continua propagando (teste do ciclo 1, na suíte).

---

## R5. Regressão — caminho normal (evidência)

```
$ timeout 30 python3 main.py 127.0.0.1 -p 9 --timeout 1
TCP/9: closed (127.0.0.1)
EXIT=0                                     # sem nenhuma mensagem de EMFILE falsa

$ timeout 30 python3 main.py 127.0.0.1 -p 9 --mode udp --timeout 1
UDP/9: closed (127.0.0.1)
EXIT=0                                     # idem, UDP

$ timeout 30 python3 main.py 127.0.0.1 -p 9 --timeout 1 -v
TCP/9: closed (127.0.0.1)
EXIT=0
```

Nenhum falso positivo, nenhum fechamento/unknown espúrio, exit 0 preservado. `-v` confirma
que não há `reason`/`detail` de esgotamento no caminho normal.

**Regressões detectadas no ciclo 2: nenhuma.** Suíte completa passa; 0 testes removidos;
escopo do commit correto; caminho normal intacto em TCP e UDP.

### Observação residual (não é regressão nova)

VAL-005 (ciclo 1, teórico) persiste: após imprimir o erro, o processo aguarda as threads
restantes até o `--timeout` (medido: 3.15 s com `--timeout 3`; 1.13 s com o timeout padrão).
Impacto operacional hoje é cosmético (a saída de erro é imediata) e o critério de aceitação
não exige encerramento instantâneo — fica registrado como pendência menor, sem bloquear.

---

## R6. Tabela-resumo do ciclo 2

| ID original | Severidade | Estado | Evidência (comando/teste/saída) | Observações |
|---|---|---|---|---|
| VAL-001 / SEC-008 — EMFILE/ENFILE mascarado em `discovery/tcp.py` e `discovery/udp.py` | P3→P2 (ciclo 1) | **RESOLVED** | §R3: `ulimit -n 10` → exit 1 + `error: too many open files during scan; reduce --concurrency or increase the file descriptor limit (ulimit -n)` em TCP **e** UDP; 0 ocorrências de `socket_error`; sem traceback; 3/3 + 2/2 determinístico | Causa raiz corrigida nos dois probes por `errno`; handler de `main.py` (ciclo 1) agora alcançável; teste novo reproduz falha real via `RLIMIT_NOFILE` sem mock |

**Contagem por estado (ciclo 2):** PASSED/RESOLVED=1 · PARTIALLY_PASSED=0 · FAILED=0 ·
NEEDS_HUMAN_REVIEW=0.

**Testes (ciclo 2):** suíte completa **138 testes — OK** (0 aprovados/reprovados: 138/0);
10 novos por nome **OK**; `main` baseline do ciclo 1 (115 testes) permanece referência.

**Regressões/bloqueios:** nenhum. Não há bloqueio para promoção do item 7. VAL-005
permanece anotado como pendência teórica pré-existente (não introduzida pelo ciclo 2).

---

## R7. Veredito consolidado após o ciclo 2

| # | Item original | Severidade | Estado ciclo 1 | Estado após ciclo 2 |
|---|---|---|---|---|
| 1–6, 8, 9 | SEC-001…006, QA-001, QA-003 | — | PASSED (7) / PARTIALLY (0 restante) | **PASSED** (mantido — fora do escopo deste ciclo, suíte confirma) |
| 7 | SEC-008 — EMFILE/ENFILE | P3 | PARTIALLY_PASSED (VAL-001) | **RESOLVED / PASSED** |

**Veredito geral consolidado:** **PASSED** — o ciclo 2 fecha VAL-001, o único ponto que
impedia o PASSED no ciclo 1, com causa raiz corrigida, reprodução real independente e
cobertura de teste sem mock. Nenhuma regressão introduzida (138 testes OK, 0 removidos,
escopo do commit respeitado, `main` intacta em `06e63aa`).

**Itens que seguem para decisão humana (não bloqueantes, vieram do ciclo 1):**
VAL-002 (porta na comparação de origem do SEC-003), VAL-003 (confinamento do
`NETWORK_SCANNER_DB_PATH` — o único P2 remanescente de segurança), VAL-004 (migração de
permissões de bancos pré-existentes) e a revisão do `os._exit(130)` já solicitada pelo fixer.
VAL-005 (join das threads após o erro EMFILE) permanece como pendência teórica.

---

## R8. Anexo — comandos reproduzidos nesta revalidação

```bash
git branch -v; git rev-parse main audit/fix-cycle-001; git status --short
git show 7a7cd65 --stat; git show 7a7cd65 -- discovery/tcp.py discovery/udp.py main.py
git log --oneline 06e63aa..7a7cd65 --name-only | grep -c "docs/"   # 0
git diff main...audit/fix-cycle-001 --check                          # exit 0
git diff e22d86e 7a7cd65 --stat -- tests/                           # só inserções

python3 -m unittest discover -s tests                               # Ran 138 tests — OK

# reprodução real, sem mock (TEST-NET-1)
bash -c 'ulimit -n 10; python3 main.py 192.0.2.1 --concurrency 8'            # exit 1 (3×)
bash -c 'ulimit -n 10; python3 main.py 192.0.2.1 --concurrency 8 --mode udp' # exit 1 (2×)
bash -c 'ulimit -n 10; python3 main.py 192.0.2.1 --concurrency 8 -v'         # 0 socket_error, 0 Traceback

# caminho normal
python3 main.py 127.0.0.1 -p 9 --timeout 1             # closed, exit 0
python3 main.py 127.0.0.1 -p 9 --mode udp --timeout 1  # closed, exit 0

# testes novos por nome
python3 -m unittest tests.test_scanners.DescriptorExhaustionProbeTests -v                     # 5 ok
python3 -m unittest -v tests.test_targets.MainTargetFlowTests.test_descriptor_exhaustion_surfaces_actionable_error_under_real_fd_limit   # ok (sem mock)
```

---

**Fim do relatório.** Validador: QA Validator independente — nenhuma alteração em código de
produção; única escrita: `docs/audit/VALIDATION_REPORT.md`.

---

# REVALIDAÇÃO — CICLO 3

**Projeto:** Network Scanner (`/home/marcelo/projetos/scan`)
**Validador:** QA Validator (independente) — **modo somente leitura em código de produção**
**Branch validada:** `audit/fix-cycle-001` — HEAD **`229c111`** (acima de `7a7cd65`, ciclo 2)
**Base:** `main` — `06e63aa` (intacta, não tocada)
**Data:** 2026-12-01 06:45 (-03)
**Ambiente:** Linux x86_64, `python3`, árvore de trabalho sem checkout/reset/stash
**Escopo desta revalidação:** exclusivamente **SEC-014** (P2 — escape por symlink no
`NETWORK_SCANNER_DB_PATH`) e **SEC-015** (P3 — caminhos com `%2f`/`%5c`), os dois gaps do
SEC-001 abertos pela reauditoria (`SECURITY_AUDIT.md` §8.2). O conteúdo dos ciclos 1 e 2
acima foi preservado sem alteração.

> Nenhuma declaração do `FIX_REPORT.md` foi tratada como prova. Todos os estados abaixo têm
> evidência executada por mim (comando + saída real). Nenhum código de produção foi alterado.

---

## V1. Estado do Git (evidência)

```
$ git branch -v
* audit/fix-cycle-001 229c111 fix(knowledge): reject symlinked and percent-encoded database override paths [AUDIT-001 ciclo 3]
  main                06e63aa feat: Network Scanner CLI with TCP/UDP discovery, raw communication sessions and complete test suite

$ git rev-parse main audit/fix-cycle-001
06e63aa66cdbe8968de9527ddbe1b40497769ca9     # main intacta, não tocada
229c11185dffd1ac6e3fc497abbc34e14d5e3eba     # HEAD do ciclo 3

$ git status --short
?? AGENTS.md
?? docs/                                          # apenas untracked — worktree limpo

$ git show 229c111 --stat
 knowledge/database.py   | 49 +++++++++++++++++++++++++++-
 tests/test_knowledge.py | 87 +++++++++++++++++++++++++++++++++++++++++++++++++
 2 files changed, 135 insertions(+), 1 deletion(-)

$ git show 229c111 --name-only --format="%H %s"
229c11185dffd1ac6e3fc497abbc34e14d5e3eba fix(knowledge): reject symlinked and percent-encoded database override paths [AUDIT-001 ciclo 3]
knowledge/database.py
tests/test_knowledge.py

$ git diff 7a7cd65 229c111 --stat
 knowledge/database.py   | 49 +++++++++++++++++++++++++++-
 tests/test_knowledge.py | 87 +++++++++++++++++++++++++++++++++++++++++++++++++
 2 files changed, 135 insertions(+), 1 deletion(-)

$ git log --oneline 06e63aa..229c111 --name-only | grep -c "^docs/"
0                                                 # nenhum commit toca docs/audit/

$ git diff main...audit/fix-cycle-001 --stat
 CLI/parser.py           |  14 ++-
 README.md               |   4 +
 discovery/tcp.py        |  20 ++-
 discovery/udp.py        |  16 ++-
 knowledge/api.py        |  28 +-
 knowledge/database.py   |  65 +++-
 main.py                 |  62 +++-
 tests/test_knowledge.py | 231 ++++++++-
 tests/test_scanners.py  |  91 +++-
 tests/test_targets.py   | 326 ++++++++---
 10 files changed, 796 insertions(+), 61 deletions(-)

$ git diff main...audit/fix-cycle-001 --check
(sem saída — exit 0)
```

**Escopo do ciclo 3:** exatamente os 2 arquivos previstos — `knowledge/database.py` e
`tests/test_knowledge.py`. **Nada além.** Nenhum arquivo fora do lote, nenhum commit em
`docs/`, `main` preservada em `06e63aa`, 11 commits acima da base. Escopo **conforme o
autorizado**.

---

## V2. Suíte de testes (contagem REAL)

```
$ python3 -m unittest discover -s tests
....................................................................................................................................SIGINT shutdown measured in 0.003s
...ERROR: port knowledge update failed: download failed
.........

Ran 144 tests in 3.157s

OK
```

**144 testes — OK** (executado 2×: 3.186 s e 3.157 s; ambos `OK`). A linha
`ERROR: port knowledge update failed: download failed` é saída de logging do teste negativo
`test_update_knowledge_failure_prints_error_and_returns_2` (não é falha — resultado final `OK`).
**0 aprovados/reprovados: 144/0.**

Aritmética conferida por contagem de nomes (baseline ciclo 2 `7a7cd65` via `git archive`,
sem tocar no repositório):

| Arquivo | defs em `7a7cd65` | defs em `229c111` | Delta |
|---|---|---|---|
| `tests/test_knowledge.py` | 24 | 30 | **+6** |
| `tests/test_scanners.py` | 36 | 36 | 0 |
| `tests/test_targets.py` | 39 | 39 | 0 |

`comm -13` (nomes removidos) → **vazio**: nenhum teste removido, renomeado ou enfraquecido.
138 (ciclo 2) + 6 = **144**.

---

## V3. SEC-014 — escape por symlink (P2)

### Critério de aceitação (SECURITY_AUDIT §8.2)
"Symlink apontando para fora do diretório base deve ser rejeitado e não criar arquivo."

### Verificação 1 — reprodução independente, SEM mock, leaf symlink

Ambiente criado por mim:

```
$ ln -s /tmp/opencode/val3/target/real.sqlite3 /tmp/opencode/val3/link.sqlite3
$ ls -la /tmp/opencode/val3/ | grep link.sqlite3
lrwxrwxrwx ... link.sqlite3 -> /tmp/opencode/val3/target/real.sqlite3
$ ls -A /tmp/opencode/val3/target | wc -l
0                       # diretório-alvo VAZIO antes do teste

$ NETWORK_SCANNER_DB_PATH=/tmp/opencode/val3/link.sqlite3 python3 -c \
    "from knowledge.database import KnowledgeDatabase; KnowledgeDatabase()"
ValueError: NETWORK_SCANNER_DB_PATH must not be a symbolic link
EXIT=1

$ ls -A /tmp/opencode/val3/target | wc -l
0                       # NENHUM arquivo criado fora do caminho aparente
```

Determinismo: 3/3 execuções com `ValueError` e alvo vazio.

### Verificação 2 — parent symlink (diretório)

```
$ ln -s /tmp/opencode/val3/realdir /tmp/opencode/val3/dlink
$ NETWORK_SCANNER_DB_PATH=/tmp/opencode/val3/dlink/x.sqlite3 python3 -c \
    "from knowledge.database import KnowledgeDatabase; KnowledgeDatabase()"
ValueError: NETWORK_SCANNER_DB_PATH must not reside in a symbolic-linked directory
EXIT=1
$ ls -A /tmp/opencode/val3/realdir | wc -l
0                       # nada criado
```

### Verificação 3 — caminho normal ACEITO (contra sobre-bloqueio) + modo 0600

```
$ NETWORK_SCANNER_DB_PATH=/tmp/opencode/val3/ok/knowledge.sqlite3 python3 -c "..."
opened: /tmp/opencode/val3/ok/knowledge.sqlite3
mode octal: 0o600
$ ls -l → -rw------- 1 marcelo marcelo 28672 ... knowledge.sqlite3
```

Também aceitos: caminho aninhado inexistente (`/tmp/opencode/val3/deep/a/b/knowledge.sqlite3`,
fluxo de `mkdir(parents=True)`) e o **path padrão** sem override
(`HOME=/tmp/opencode/val3/home_default python3 main.py 127.0.0.1 --timeout 1 --profile
default` → exit 0, `.network-scanner/knowledge.sqlite3` criado com modo `600`).

### Verificação 4 — via CLI real (caminho que o operador usa)

O banco só é aberto quando `--profile`/`--update-knowledge` é usado **sem** `-p`
(`main.py:185-196`); com `-p` o bloco do perfil é saltado e o override não é tocado
(comportamento pré-existente, não regressão).

```
$ NETWORK_SCANNER_DB_PATH=/tmp/opencode/val3/link.sqlite3 python3 main.py 127.0.0.1 \
    --timeout 1 --profile default
error: could not read local port knowledge: NETWORK_SCANNER_DB_PATH must not be a symbolic link
EXIT=2                      # erro tratado, sem traceback
$ grep -c Traceback → 0
$ ls -A /tmp/opencode/val3/target | wc -l → 0

$ NETWORK_SCANNER_DB_PATH=/tmp/opencode/val3/dlink/x.sqlite3 python3 main.py ... --profile default
error: could not read local port knowledge: NETWORK_SCANNER_DB_PATH must not reside in a symbolic-linked directory
EXIT=2 ; realdir permanece vazio
```

### Verificação 5 — leaf symlink pendente e leaf apontando para diretório

```
$ ln -s /tmp/opencode/val3/nowhere/none.sqlite3 /tmp/opencode/val3/dangling.sqlite3
ValueError: NETWORK_SCANNER_DB_PATH must not be a symbolic link     # dangling rejeitado

$ ln -s /tmp/opencode/val3/ok /tmp/opencode/val3/dirlink.sqlite3
ValueError: NETWORK_SCANNER_DB_PATH must not be a symbolic link     # link-para-dir rejeitado
```

### Verificação 6 — RED independente (os testes não são vacuos)

Código pré-correção (`7a7cd65`) exportado via `git archive` para
`/tmp/opencode/val3/redcheck` (repositório intocado) com os testes novos copiados:

```
$ python3 -m unittest -v tests.test_knowledge.DatabasePathTests
FAIL: test_environment_override_rejects_symlinked_database_file ... AssertionError: ValueError not raised
FAIL: test_environment_override_rejects_symlinked_parent_directory ... AssertionError: ValueError not raised
FAIL: test_environment_override_rejects_dangling_symlinked_database_file ... AssertionError: ValueError not raised
FAIL: test_environment_override_rejects_percent_encoded_traversal (encoded='..%2f..%2f') ...
FAIL: test_environment_override_rejects_percent_encoded_traversal (encoded='..%2F..%2F') ...
FAIL: test_environment_override_rejects_percent_encoded_traversal (encoded='..%5c') ...
FAIL: test_environment_override_rejects_percent_encoded_traversal (encoded='..%5C') ...
Ran 9 tests ... FAILED (failures=7)
```

Os 2 testes de aceitação (`without_symlinks`, `percent_character_outside_separators`) passam
nos dois estados — são controles negativos contra sobre-bloqueio. **RED confirmado.**

### Verificação 7 — mecanismo no código (`git show 229c111`)

`knowledge/database.py:27-47` (`_reject_symlinked_override`) e `:71-72`:

- `os.path.islink(path)` sobre o **componente final** (`expanded_path`);
- `os.path.lexists(parent) and os.path.islink(parent)` sobre o **pai imediato**;
- chamada dentro de `default_database_path()`, **antes** de qualquer `mkdir`/`os.open`
  (que ocorrem em `KnowledgeDatabase.__init__:84-89`);
- `grep -n "realpath\|\.resolve("` em `database.py` → **nenhuma ocorrência de código**
  (sobe menção em docstring). **Confirmado: sem resolução do caminho inteiro**, conforme a
  justificativa de evitar falso positivo em prefixos symlink do sistema (`/tmp`, `/var` no
  macOS). A decisão está documentada no docstring.

### RESIDUAL REPRODUZIDO POR MIM — ancestor intermediário continua escapando

A inspeção para na folha e no pai imediato. Symlink em ancestral **acima** do pai imediato
segue redirecionando a criação. Reproduzido, sem mock:

```
# (a) pai imediato INEXISTENTE + symlink acima dele
$ mkdir -p /tmp/opencode/val3/byp/escape_real
$ ln -s /tmp/opencode/val3/byp/escape_real /tmp/opencode/val3/byp/linkdir
$ NETWORK_SCANNER_DB_PATH=/tmp/opencode/val3/byp/linkdir/sub/x.sqlite3 python3 -c "...KnowledgeDatabase()..."
accepted: /tmp/opencode/val3/byp/linkdir/sub/x.sqlite3          # ACEITO
$ find /tmp/opencode/val3/byp/escape_real -printf '%y %p\n'
d .../escape_real
d .../escape_real/sub
f .../escape_real/sub/x.sqlite3                                  # arquivo CRIADO fora

# (b) pai imediato é diretório REAL por trás do symlink
$ mkdir -p /tmp/opencode/val3/byp2/escape_real2/realdir
$ ln -s /tmp/opencode/val3/byp2/escape_real2 /tmp/opencode/val3/byp2/linkdir
$ NETWORK_SCANNER_DB_PATH=/tmp/opencode/val3/byp2/linkdir/realdir/x.sqlite3 ...
accepted
$ find /tmp/opencode/val3/byp2/escape_real2 -printf '%y %p\n' → .../escape_real2/realdir/x.sqlite3
```

Em ambos os casos um symlink aponta para fora do diretório aparentemente escolhido e o
arquivo SQLite **é criado lá** — exatamente a condição que o critério do SEC-014 manda
rejeitar. O residual estava **declarado** pelo fixer (`FIX_REPORT.md` ciclo 3, "Risco
residual conhecido") e decorre da decisão de não usar `realpath` + allowlist, reservada
para aprovação humana. Não é regressão nova (era pior antes: nenhum nível era protegido),
mas significa que a **classe** "escape via symlink" não está fechada — apenas os dois
primeiros níveis.

### Resultado

| Aspecto | Resultado |
|---|---|
| Vetor reportado (leaf + pai imediato) | **fechado**, verificado sem mock, via API e via CLI, determinístico, RED confirmado |
| Causa raiz (validação antes de qualquer I/O) | **endereçada** para os dois níveis inspecionados |
| Symlink pendente / link-para-diretório | rejeitados |
| Falso positivo em caminhos legítimos | não observado (path padrão, aninhado, pré-existente, override absoluto) |
| Classe geral (ancestral intermediário) | **aberta** — residual reproduzido em 2 variantes |

**SEC-014: PARTIALLY_PASSED** — o achado como reportado está resolvido e bem testado, mas
a proteção é limitada a 2 níveis; o escape por ancestral intermediário continua possível e
exige `resolve` + allowlist (decisão de interface reservada a humano).

---

## V4. SEC-015 — `%2f`/`%5c` (P3)

### Critério de aceitação (SECURITY_AUDIT §8.2)
"Path com `..%2f` deve ser rejeitado ou normalizado com segurança."

### Verificação executada (sem mock)

```
$ NETWORK_SCANNER_DB_PATH='/tmp/opencode/val3/ok/..%2f..%2fx.sqlite3' python3 -c "..."
ValueError: NETWORK_SCANNER_DB_PATH must not contain URL-encoded path separators ('%2f' or '%5c')
   exit=1

..%2F..%2F  → ValueError (mesma mensagem), exit=1     # case-insensitive
..%5c       → ValueError, exit=1
..%5C       → ValueError, exit=1
```

### Controle de sobre-bloqueio — `%` fora dessas sequências

```
/tmp/opencode/val3/ok/we%ird.sqlite3  → accepted: /tmp/opencode/val3/ok/we%ird.sqlite3
/tmp/opencode/val3/ok/100%25.sqlite3  → accepted: /tmp/opencode/val3/ok/100%25.sqlite3
/tmp/opencode/val3/ok/a%2fb_c.sqlite3 → ValueError    # %2f em qualquer posição, não só em '..%2f'
$ ls -l → -rw------- ... 100%25.sqlite3, we%ird.sqlite3     # criados, modo 0600, %preservado
```

Nomes de arquivo com `%` legítimos em Unix **continuam aceitos** — não houve sobre-bloqueio
de todo `%`. A regra é estreita (`%2f`/`%5c`, case-insensitive), que é o comportamento
correto: o fixer **não** bloqueou `%` indiscriminadamente.

Mecanismo confirmado em `knowledge/database.py:12-24, 71`:
`override.lower()` + `"%2f" in lowered or "%5c" in lowered` → `ValueError`; aplicado ao
**valor cru** do ambiente (`override`), antes da expansão/normalização e antes de qualquer
I/O. Também confirmado via RED (§V3 verificação 6): os 4 subtests de
`test_environment_override_rejects_percent_encoded_traversal` falham em `7a7cd65`.

### Resultado

**SEC-015: PASSED** — critério atendido (rejeição clara, sem criar arquivo), sem
sobre-bloqueio, com controle negativo e verificação RED independente.

---

## V5. Testes novos executados por nome (saída real)

```
$ python3 -m unittest -v tests.test_knowledge.DatabasePathTests
test_environment_override_rejects_symlinked_database_file ... ok
test_environment_override_rejects_dangling_symlinked_database_file ... ok
test_environment_override_rejects_symlinked_parent_directory ... ok
test_environment_override_accepts_path_without_symlinks ... ok
test_environment_override_accepts_percent_character_outside_separators ... ok
test_environment_override_rejects_percent_encoded_traversal ... ok
Ran 6 tests in 0.105s — OK

$ python3 -m unittest -v tests.test_knowledge.DatabasePathTests   (classe completa, 9 testes)
Ran 9 tests in 0.205s — OK
```

Qualidade: os 4 testes de rejeição são substantivos (afirmam `ValueError` **e** ausência
de criação — o de parent faz `iterdir()` no destino); os 2 de aceitação funcionam como
controles contra sobre-bloqueio. Nenhum teste mocka o que deveria ser real.

---

## V6. Regressões e efeitos colaterais

```
$ timeout 30 python3 main.py 127.0.0.1 -p 9 --timeout 1
TCP/9: closed (127.0.0.1)      EXIT=0     # regressão exigida — sem falso positivo

$ timeout 30 python3 main.py 127.0.0.1 -p 9 --mode udp --timeout 1
UDP/9: closed (127.0.0.1)      EXIT=0

$ HOME=/tmp/opencode/val3/home_default python3 main.py 127.0.0.1 --timeout 1 --profile default
EXIT=0 ; .network-scanner/knowledge.sqlite3 modo 600     # path padrão intacto

$ NETWORK_SCANNER_DB_PATH=/tmp/opencode/val3/ok/knowledge.sqlite3 python3 main.py 127.0.0.1 \
    --timeout 1 --profile default          # controle positivo completo, 18 linhas, EXIT=0
```

**Regressões detectadas: nenhuma.** Suíte 144/144 OK; 0 testes removidos; escopo do commit
correto; caminho normal intacto em TCP/UDP; path padrão intacto; override absoluto normal
intacto (SEC-001 e SEC-002 continuam válidos); `..` literal continua rejeitado (coberto pela
suíte).

### Novos achados do validador neste ciclo

| ID | Severidade | Descrição | Status |
|---|---|---|---|
| **VAL-006** | P2 | **SEC-014 incompleto:** `_reject_symlinked_override` inspeciona apenas a folha e o pai imediato. Symlink em ancestral intermediário (2 variantes reproduzidas em §V3, sem mock) permite criar o SQLite fora do diretório aparente. Fechar exige resolução real do caminho + allowlist de diretório-base — decisão de interface reservada a humano. | Aberto — deriva de VAL-003 |
| VAL-007 | P3 (informativo) | A validação do override só é alcançada quando o banco é efetivamente aberto (`--profile` sem `-p`, ou `--update-knowledge`); scans com `-p` não consultam o caminho. Comportamento pré-existente e correto (nenhum I/O de banco ocorre), registrado para clareza. | Informativo — não é falha |

Pendências anteriores **não bloqueantes** seguem abertas e inalteradas: VAL-002 (porta na
comparação de origem do SEC-003), VAL-003 (confinamento do override), VAL-004 (bancos
pré-existentes em 0644 sem migração), VAL-005 (join de threads após EMFILE), SEC-016
(`shutdown(wait=False)` não interrompe workers em I/O bloqueante — limitação arquitetural
conhecida), SEC-017 (`os._exit(130)` pula `__exit__`/`atexit`; SQLite em journal mode
`delete` é crash-safe, impacto prático nulo) e a pendência de **auditoria técnica
independente pelo `qa-analyst`**, não realizada por falhas reiteradas de infraestrutura
(modelo indisponível/encerramento sem persistência/timeout), registrada no
`QA_ANALYSIS.md` §0.

---

## V7. Tabela-resumo do ciclo 3

| ID original | Sev. | Estado | Evidência (comando/teste/saída) | Observações |
|---|---|---|---|---|
| **SEC-014** — escape por symlink (leaf/pai) | P2 | **PARTIALLY_PASSED** | `NETWORK_SCANNER_DB_PATH=/tmp/opencode/val3/link.sqlite3` → `ValueError: ... must not be a symbolic link`, exit 1, `target/` vazio (3/3); `dlink/x.sqlite3` → `ValueError: ... symbolic-linked directory`, exit 1, `realdir/` vazio; CLI `--profile` → exit 2, mensagem limpa, sem `Traceback`; path normal aceito em `0o600`; RED 7/9 em `7a7cd65` | Vetor reportado fechado na causa raiz (validação antes de qualquer I/O); **residual:** ancestral intermediário escapa (VAL-006, 2 variantes reproduzidas) |
| **SEC-015** — `..%2f`/`..%5c` | P3 | **PASSED** | `..%2f..%2f`, `..%2F..%2F`, `..%5c`, `..%5C` → `ValueError`, exit 1, arquivo não criado; `we%ird.sqlite3` e `100%25.sqlite3` aceitos em `0o600` (sem sobre-bloqueio); RED 4 subtests em `7a7cd65` | Regra estreita e case-insensitive aplicada ao valor cru do ambiente, antes de qualquer I/O |

**Contagem por estado (ciclo 3):** PASSED=1 · PARTIALLY_PASSED=1 · FAILED=0 ·
NEEDS_HUMAN_REVIEW=0.

**Testes (ciclo 3):** suíte completa **144 testes — OK** (144 aprovados / 0 reprovados),
executada 2×; 6 testes novos por nome **OK**; 0 testes removidos ou enfraquecidos;
baseline do ciclo 2 (138) reproduzida por `git archive`.

**Escopo do commit:** `229c111` toca **somente** `knowledge/database.py` (+49/−1) e
`tests/test_knowledge.py` (+87). Nada além. `main` em `06e63aa`, 0 commits em `docs/`,
`git diff main...branch --check` limpo.

---

## V8. Veredito do ciclo 3 e veredito final consolidado

### Veredito do ciclo 3: **PARTIALLY_PASSED**

Os dois gaps abertos pela reauditoria foram endereçados com correção de causa raiz
(validação antes de qualquer `mkdir`/`os.open`), testes substantivos com RED comprovado,
sem falso positivo em caminhos legítimos e sem regressão. **SEC-015 está integralmente
resolvido.** **SEC-014** tem o vetor reportado fechado, mas a proteção cobre apenas folha
e pai imediato: escape por symlink em ancestral intermediário continua possível
(VAL-006), de modo que a classe de risco — confinamento do `NETWORK_SCANNER_DB_PATH`
derivada do SEC-001 P1 original — permanece **parcialmente mitigada**. Nada impede o merge
do commit; o que permanece é a decisão de política de confinamento.

### Veredito FINAL CONSOLIDADO do ciclo 001: **PARTIALLY_PASSED** (com NEEDS_HUMAN_REVIEW em 1 ponto)

| Item original | Sev. | Estado após ciclo 3 |
|---|---|---|
| SEC-001 (`..` no override) | P1 | PASSED — mantido; **proteção ainda lexical + 2 níveis de symlink** (residual VAL-006) |
| SEC-002 (permissões 0644) | P2 | PASSED — mantido (`0o600` na criação) |
| SEC-003 (redirects IANA) | P2 | PASSED — mantido |
| SEC-004 (bind 0.0.0.0 sem aviso) | P2 | PASSED — mantido |
| SEC-005 (`--source-port`) | P3 | PASSED — mantido |
| SEC-006 (amplificação UDP) | P3 | PASSED — mantido |
| SEC-007 / QA-003 (FQDN trailing dot) | P3 | PASSED — mantido |
| QA-001 (SIGINT) | P2 | PASSED — mantido (0.002 s medido) |
| SEC-008 (EMFILE/ENFILE) | P3→P2 | RESOLVIDO no ciclo 2 — mantido |
| **SEC-014** (symlink) | **P2** | **PARTIALLY_PASSED** (este ciclo) |
| **SEC-015** (`%2f`/`%5c`) | **P3** | **PASSED** (este ciclo) |

Nenhum dos 9 critérios de aceitação aprovados falhou; os 11 commits da branch respeitam a
governança (sem tocar `main`, sem commits em `docs/audit/`, escopo por item). A suíte
evoluiu 115 → **144 testes, todos verdes**, sem remoção ou enfraquecimento de testes.

**Por que PARTIALLY_PASSED e não PASSED:** a origem P1 do ciclo (SEC-001 — escrita
arbitrária via `NETWORK_SCANNER_DB_PATH`) permanece apenas parcialmente mitigada. A
recomendação original do `SECURITY_AUDIT.md:69` ("restrinja o caminho resolvido a um
diretório seguro conhecido") **não foi implementada**: caminhos absolutos arbitrários são
intencionalmente aceitos e o escape por symlink em ancestral intermediário é reproduzível
(VAL-003/VAL-006).

**Intervenção humana necessária (não bloqueante para o merge):**
1. **Política de confinamento do `NETWORK_SCANNER_DB_PATH`** (VAL-003/VAL-006): decidir se
   o override passa a ser restrito a um diretório-base (`~/.network-scanner/` ou
   `XDG_DATA_HOME`), com resolução real do caminho — mudança de interface documentada e
   reservada; **obrigatória antes de uso multi-usuário/CI**.
2. VAL-004 — migração de permissões de bancos pré-existentes em 0644 para 0600.
3. VAL-002 — incluir a porta na comparação de origem do SEC-003.
4. VAL-005 / SEC-016 — workers em I/O bloqueante após `shutdown(wait=False)`; revisar se a
   arquitetura evoluir para async/select.
5. SEC-017 — documentar que `os._exit(130)` pula cleanup intencionalmente (SQLite crash-safe).
6. Auditoria técnica independente dedicada pelo `qa-analyst` — **não realizada** por falhas
   reiteradas de infraestrutura de subagentes; ainda pendente.

---

## V9. Anexo — comandos reproduzidos nesta revalidação

```bash
git branch -v; git rev-parse main audit/fix-cycle-001; git status --short
git show 229c111 --stat; git show 229c111 --name-only --format="%H %s"
git diff 7a7cd65 229c111 --stat; git diff main...audit/fix-cycle-001 --stat
git log --oneline 06e63aa..229c111 --name-only | grep -c "^docs/"        # 0
git diff main...audit/fix-cycle-001 --check                               # exit 0
git archive 7a7cd65 | tar -x -C /tmp/opencode/val3/c2check               # baseline ciclo 2
git archive 7a7cd65 | tar -x -C /tmp/opencode/val3/redcheck              # RED check

python3 -m unittest discover -s tests                                    # Ran 144 tests — OK (2x)
python3 -m unittest -v tests.test_knowledge.DatabasePathTests            # Ran 9 tests — OK
grep -c 'def test_' tests/*.py                                           # 30 / 36 / 39
comm -23 <(grep -ho 'def test_[a-z_0-9]*' tests/*.py|sort) \
        <(cd /tmp/opencode/val3/c2check && grep -ho 'def test_[a-z_0-9]*' tests/*.py|sort)   # 6 nomes novos
comm -13 ...                                                             # vazio (0 removidos)
grep -n "realpath\|\.resolve(" knowledge/database.py                     # nenhum em código

# SEC-014 (sem mock)
NETWORK_SCANNER_DB_PATH=/tmp/opencode/val3/link.sqlite3 python3 -c \
  "from knowledge.database import KnowledgeDatabase; KnowledgeDatabase()"   # ValueError, exit 1
NETWORK_SCANNER_DB_PATH=/tmp/opencode/val3/dlink/x.sqlite3 python3 -c ...   # ValueError, exit 1
NETWORK_SCANNER_DB_PATH=/tmp/opencode/val3/ok/knowledge.sqlite3 python3 -c ...  # aceito, 0o600

# residual VAL-006 (sem mock)
NETWORK_SCANNER_DB_PATH=/tmp/opencode/val3/byp/linkdir/sub/x.sqlite3 python3 -c ...    # ACEITO → escape
NETWORK_SCANNER_DB_PATH=/tmp/opencode/val3/byp2/linkdir/realdir/x.sqlite3 python3 -c ... # ACEITO → escape

# SEC-015 (sem mock)
NETWORK_SCANNER_DB_PATH='/tmp/opencode/val3/ok/..%2f..%2fx.sqlite3' python3 -c ...     # ValueError, exit 1
NETWORK_SCANNER_DB_PATH='/tmp/opencode/val3/ok/we%ird.sqlite3' python3 -c ...          # aceito

# CLI
NETWORK_SCANNER_DB_PATH=/tmp/opencode/val3/link.sqlite3 python3 main.py 127.0.0.1 \
  --timeout 1 --profile default                    # exit 2, erro limpo, sem Traceback, nada criado
python3 main.py 127.0.0.1 -p 9 --timeout 1        # TCP/9: closed, exit 0
python3 main.py 127.0.0.1 -p 9 --mode udp --timeout 1   # UDP/9: closed, exit 0
```

---

**Fim da revalidação do ciclo 3.** Validador: QA Validator independente — nenhuma
alteração em código de produção; única escrita: este arquivo
(`docs/audit/VALIDATION_REPORT.md`). Nenhum checkout/reset/stash executado; `main`
preservada em `06e63aa`. Artefatos de teste criados apenas em `/tmp/opencode/val3`
(removidos ao final da validação).