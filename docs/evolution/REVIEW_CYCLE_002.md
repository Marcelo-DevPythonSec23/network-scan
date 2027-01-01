# REVIEW_CYCLE_002 — Validação Independente do Incremento EVO-002 (comando `discover`)

**Papel:** QA/Revisor independente (somente leitura no código de produção).
**Escopo:** branch `evolution/cycle-002`, commits acima de `229c111`: `829c5cc` (pacotes `__init__.py`, dívida QA-006) e `258a63c` (descoberta de hosts).
**Data da validação:** 2026-12-01
**Ambiente:** Linux, Python 3 (`python3 -m unittest`), repositório em `/home/marcelo/projetos/scan`.
**Única escrita produzida por esta revisão:** este arquivo (`docs/evolution/REVIEW_CYCLE_002.md`).

---

## 1. Estado do repositório (verificado, não declarado)

```
$ git branch -v
  audit/fix-cycle-001 229c111 fix(knowledge): reject symlinked and percent-encoded database override paths [AUDIT-001 ciclo 3]
* evolution/cycle-002 258a63c feat(discovery): add TCP-based IPv4 host discovery [EVO-002]
  main                06e63aa feat: Network Scanner CLI with TCP/UDP discovery, ...

$ git log --oneline -4
258a63c feat(discovery): add TCP-based IPv4 host discovery [EVO-002]
829c5cc chore(packaging): declare CLI, discovery and fingerprint packages [AUDIT-001 QA-006]
229c111 fix(knowledge): reject symlinked and percent-encoded database override paths [AUDIT-001 ciclo 3]
7a7cd65 fix(discovery): surface file-descriptor exhaustion instead of masking it as port state ...

$ git status --short
?? AGENTS.md
?? docs/
```

- `main` permanece em `06e63aa` — **ponteiro intacto, não alterado**.
- Working tree de arquivos rastreados é idêntico ao HEAD `258a63c`: `git status --porcelain --untracked-files=no` retornou vazio. Todos os testes e cenários abaixo rodaram contra o código efetivamente comitado em `258a63c`.
- `AGENTS.md` e `docs/` são **untracked**; portanto não aparecem (e não poderiam aparecer) no diff versionado.

```
$ git diff 229c111..evolution/cycle-002 --stat
 CLI/__init__.py         |   1 +
 CLI/parser.py           |  79 ++++++++++-
 README.md               |  81 +++++++++--
 discovery/__init__.py   |   1 +
 discovery/hosts.py      | 131 ++++++++++++++++++
 fingerprint/__init__.py |   1 +
 main.py                 | 130 +++++++++++++++---
 tests/test_hosts.py     | 358 ++++++++++++++++++++++++++++++++++++++++++++++++
 tests/test_targets.py   |  42 ++++--
 9 files changed, 773 insertions(+), 51 deletions(-)
```

- `git diff --name-only | grep -E "^(docs/|AGENTS\.md)"` → nenhum resultado: **o diff não toca `docs/` nem `AGENTS.md`**.
- Escopo confinado ao incremento + dívida QA-006 (três `__init__.py` de 1 linha, commit separado `829c5cc`, documentado em `CYCLE_002.md` seção 1). Nenhum módulo fora do escopo (`discovery/tcp.py`, `discovery/udp.py`, `discovery/dns.py`, `network/*`, `knowledge/*`, `fingerprint/OS.py`) foi tocado.
- Baseline comparativo executado em cópia temporária do repositório em `/tmp/opencode` (checkout de `229c111` na cópia; repositório original intacto): `Ran 144 tests ... OK`. Arquivos temporários removidos ao final.

---

## 2. Tabela-resumo por área

| # | Área | Estado | Evidência principal | Observações |
|---|---|---|---|---|
| 1 | Git / integridade de branches | **PASSED** | `git branch -v`, `git log`, `git status` | main intacta; working tree == 258a63c |
| 2 | Escopo do diff | **PASSED** | `git diff --name-status` | sem mudanças fora do incremento; sem docs/AGENTS.md |
| 3 | Suíte de regressão | **PASSED** | `python3 -m unittest discover -s tests` → 176 OK (baseline 144 OK) | +32 testes, nenhum removido |
| 4 | Testes do novo módulo | **PASSED** | `python3 -m unittest -v tests.test_hosts` → 32 OK | nomes na seção 3.2 |
| 5 | Integridade dos testes existentes | **PASSED** | diff de `tests/test_targets.py` | 1 teste refatorado, sem enfraquecimento (seção 4) |
| 6 | Funcional CLI (cenários a–h) | **PASSED** | 15+ execuções reais, seção 5 | todos os resultados batem com o esperado |
| 7 | Semântica do módulo + adversarial | **PASSED** | seção 6 (i–vi) + `0.0.0.0/0` + EMFILE real | REV-001 (P3) e REV-002 (P3) |
| 8 | Documentação (README) | **PARTIALLY_PASSED** | diff README + verificação cruzada | REV-001: limite 1024 documentado para hostname mas não aplicado; REV-004: dedup/normalização não documentados |
| 9 | Concorrência / recursos / interrupção | **PASSED** | instrumentação, contagem de FDs, SIGINT real | REV-003 (P3): resumo ausente na saída por EMFILE |
| 10 | Aderência ao AGENTS.md | **PASSED** | seção 10 | seção 10 deste relatório |

**Veredicto final do incremento: PARTIALLY_PASSED** — funcionalmente correto, testado e sem regressões; ressalvas P3 (limite de hosts não aplicado a hostnames + inexatidão correspondente no README, e omissões documentais menores). Nenhum bloqueador de merge. Nenhum item exige decisão humana obrigatória neste ciclo.

---

## 3. Testes executados (comando + resultado real)

### 3.1 Suíte completa

```
$ python3 -m unittest discover -s tests
....................................................................................................................................................................SIGINT shutdown measured in 0.003s
............
----------------------------------------------------------------------
Ran 176 tests in 3.312s

OK
```

Repetida 3x durante a validação: `176 tests ... OK` (3.312s / 3.302s / idem).

Baseline (cópia em `/tmp/opencode`, checkout `229c111`):

```
$ python3 -m unittest discover -s tests
Ran 144 tests in 3.197s

OK
```

Delta real: **+32 testes** (144 → 176). `tests/test_hosts.py` contribui 32 métodos `def test_` (16+32+30+24+36+39 = 177 métodos hoje; 176 executados — a mesma discrepância de 1 método já existia no baseline, 145 métodos vs 144 executados; método auxiliar/não coletado, comportamento inalterado).

### 3.2 Módulo novo, verboso

```
$ python3 -m unittest -v tests.test_hosts
...
Ran 32 tests in 0.160s

OK
```

Nomes executados (32/32 `ok`): DiscoveryParserTests (6), ExpandTargetTests (7), DiscoverHostTests (10), HostResultTests (2), DiscoveryFlowTests (8), RunHostJobsTests (2). Destaques com valor real de teste: `test_loopback_open_and_closed_ports_count_as_up` (listener real em loopback + RST real), `test_file_descriptor_exhaustion_is_reraised`, `test_interrupt_prints_message_and_exits_130`.

### 3.3 Compilação

```
$ python3 -m compileall -q CLI discovery fingerprint knowledge network tests main.py
compileall: OK
```

---

## 4. Verificação de escopo e regressão em testes existentes

Diff completo revisado (`git diff 229c111..evolution/cycle-002`). Nada fora do incremento. Quanto a `tests/test_targets.py`, o diff altera **um único teste**, `test_probe_jobs_limit_workers_and_pass_timeout`, trocando o mock de `ThreadPoolExecutor` (MagicMock com `submit.side_effect`) por uma classe `RecordingExecutor`, para acompanhar a refatoração interna `_run_probe_jobs` → `_run_ordered_jobs`.

Comparação de força das asserções:

| Garantia | Antes (229c111) | Depois (258a63c) |
|---|---|---|
| limite de workers | `executor_type.assert_called_once_with(max_workers=2)` | `self.assertEqual(RecordingExecutor.max_workers, 2)` |
| timeout encaminhado | `submitted == [("192.0.2.1", 80, 2.5), ("192.0.2.1", 443, 2.5)]` | `calls == [("192.0.2.1", 80, 2.5), ...]` |
| ordem dos resultados | `[outcome[1] ...] == [80, 443]` | `[outcome[1] ...] == [80, 443]` |

Equivalente — **nenhum teste removido, nenhuma asserção afrouxada**, nenhum `skip` introduzido. Nenhum outro arquivo de teste foi tocado.

Regressão manual do scan de portas existente:

```
$ python3 main.py 127.0.0.1 -p 9 --timeout 1
TCP/9: closed (127.0.0.1)          EXIT=0
$ python3 main.py 127.0.0.1 -p 9 --timeout 1 --mode udp
UDP/9: closed (127.0.0.1)          EXIT=0
$ python3 main.py 127.0.0.1 --timeout 1     (perfil via SQLite)
TCP/3306 ... TCP/8443: closed       EXIT=0
```

---

## 5. Cenários funcionais (executados por mim, com saída real)

a. `python3 main.py discover --help` → usage + opções (`--ports` default `22,80,443`, `--concurrency` 1–128 default 10, `-v`), **exit 0, sem banner** (argparse sai antes de `main()` imprimir o banner).

b. `python3 main.py discover 127.0.0.1 --ports 9 --timeout 1`
```
stdout: 127.0.0.1 up (TCP/9 closed (RST))
stderr: <banner> + 1 host(s) up out of 1 scanned
EXIT=0
```
Separação de streams confirmada por redirecionamento: `2>/dev/null` mostra só a linha do host; `2>&1 1>/dev/null` mostra banner + resumo.

c. Listener TCP efêmero em 127.0.0.1 (porta 53249 sorteada) + `discover --ports 53249`:
```
exit=0; STDOUT: 127.0.0.1 up (TCP/53249 open)
STDERR tail: [... , 1 host(s) up out of 1 scanned]
```

d. `python3 main.py discover 192.0.2.1 --ports 9 --timeout 0.3 -v` (TEST-NET-1, silencioso na Internet):
```
192.0.2.1 unresponsive (no reachability signal from TCP ports 9; last observation: TCP/9 timeout)
0 host(s) up out of 1 scanned
EXIT=0
```

e. `python3 main.py discover 10.0.0.0/8 --ports 80`:
```
error: target 10.0.0.0/8 contains 16777214 hosts; the discovery limit is 1024 hosts per run
EXIT=2   (rejeição imediata; nenhum probe emitido)
```

f. `python3 main.py discover 127.0.0.0/30 --ports 9 -v`:
```
127.0.0.1 up (TCP/9 closed (RST))
127.0.0.2 up (TCP/9 closed (RST))
2 host(s) up out of 2 scanned   EXIT=0
```
Rede (`127.0.0.0`) e broadcast (`127.0.0.3`) corretamente excluídos. Cenário análogo `127.0.0.0/28` lista exatamente `.1`–`.14`.

g. Entradas inválidas — todas **exit 2**, com mensagem clara:
```
discover 2001:db8::/64        → error: argument target: discovery target must be an IPv4 address, hostname or IPv4 CIDR
discover https://example.com  → (mesma mensagem de target)
discover ::1                  → error: argument target: target must be an IPv4 address or hostname; URLs and IPv6 are not accepted
discover 127.0.0.1 --ports 0  → error: argument --ports: port must be between 1 and 65535
discover 127.0.0.1 --ports 80,→ error: argument --ports: ports must be a comma-separated list of port numbers
discover 127.0.0.1 --ports <33 portas: 1000..1032> → error: argument --ports: discovery accepts at most 32 ports
discover 127.0.0.1 --timeout 0 → error: argument --timeout: timeout must be a finite number greater than zero
discover 127.0.0.1 --concurrency 129 → error: argument --concurrency: concurrency must be between 1 and 128
discover (sem target)          → error: the following arguments are required: target
```

h. Regressão do scan existente: TCP, UDP e varredura por perfil — todos **exit 0**, saída idêntica ao baseline (seção 4).

Adversariais adicionais:
```
discover 0.0.0.0/0 → error: target 0.0.0.0/0 contains 4294967294 hosts; the discovery limit is 1024 hosts per run   EXIT=2 (imediato, sem travar)
discover localhost  --ports 9 → 127.0.0.1 up (TCP/9 closed (RST))  EXIT=0  (hostname → IPv4; IPv6 ignorado)
discover 127.0.0.0/31 --ports 9 → 127.0.0.0 e 127.0.0.1 up        (prefixos /31 sem rede/broadcast)
discover 127.0.0.1/32 --ports 9 → 127.0.0.1 up
--ports "80, 443" (com espaço) → 127.0.0.1 up (TCP/80 closed (RST))  (espaços tolerados)
```
Fronteira do limite (sem scan, via `expand_target`): `/22` → 1022 hosts aceito; `/21` → rejeitado ("contains 2046 hosts"); `/24` → 254; `/30` → 2; `/31` → 2; `/32` → 1.

---

## 6. Semântica e evidência (`discovery/hosts.py`)

| Requisito | Verificação | Resultado |
|---|---|---|
| (i) RST conta como up | `except ConnectionRefusedError: return HostResult(host, "up", ...)` (linhas 115-116) + execução real (b) + teste de loopback | **Confirmado** |
| (ii) Silêncio total = `unresponsive`, nunca "down" | ramo final (linhas 125-131) retorna `unresponsive` com evidência; execução real (d); `HostResult` rejeita state "down" (teste unitário) | **Confirmado** |
| (iii) EMFILE/ENFILE re-lançado | `_FILE_DESCRIPTOR_ERRNOS` + `raise` (linhas 119-121); teste unitário; e evidência real abaixo | **Confirmado** |
| (iv) Primeira resposta encerra as portas do host | `return` dentro do laço (linhas 113-116); teste `test_ports_are_tried_in_order...` mostra `connect.call_args_list` parando na porta 80 | **Confirmado** |
| (v) Ordem determinística | `_run_ordered_jobs` itera `zip(items, futures)` (main.py 68-72); execução real do `/28` com `--concurrency 1` vs `16` produziu **saída idêntica** ("ORDEM IDENTICA: SIM") | **Confirmado** |
| (vi) Limite antes de materializar o bloco | `expand_target` calcula `usable = num_addresses - 2 (≤/30) ou num_addresses` e compara **antes** de `network.hosts()` (linhas 83-91); `0.0.0.0/0` e `10.0.0.0/8` rejeitados instantaneamente | **Confirmado** |

Evidência adversarial real de EMFILE (não apenas mock):
```
$ bash -c "ulimit -n 24; timeout 60 python3 main.py discover 192.0.2.0/24 --ports 9 --timeout 1 --concurrency 32 -v"
192.0.2.18 unresponsive (...)
192.0.2.19 unresponsive (...)
192.0.2.20 unresponsive (...)
192.0.2.21 unresponsive (...)
error: too many open files during scan; reduce --concurrency or increase the file descriptor limit (ulimit -n)
EXIT=1
```
Resultados parciais preservados; exaustão não foi mascarada como estado de porta/host.

---

## 7. Concorrência, recursos e interrupção

**Limite de `--concurrency`** (instrumentação própria, `main._run_host_jobs` com `discover_host` instrumentado, 8 hosts):
```
concurrency=1:  max_active=1  order_ok=True  hosts=8
concurrency=3:  max_active=3  order_ok=True  hosts=8
concurrency=10: max_active=8  order_ok=True  hosts=8   (limitado pelo número de itens)
```
`workers = max(1, min(concurrency, len(items)))` (main.py 64) — comportamento conforme documentado.

**Vazamento de sockets/FDs:** `discover_host` usa `with socket.create_connection(...)` (linha 113); conexão recusada/timeout levantam antes de existir socket. Medido: 200 probes com RST + 50 timeouts → `fds before=4 after=4 delta=0`.

**Interrupção (SIGINT real, subprocesso, 254 hosts com timeout 3s e concorrência 4):**
```
exit_code=130   shutdown_seconds=0.00
STDERR tail: [INFO: starting host discovery for 192.0.2.0/24, "", host discovery interrupted]
traceback_present: False
```
O handler usa `os._exit(130)` (main.py 183), que ignora atexit/flush de buffers e join de threads — mas a mensagem é impressa com `flush=True` imediatamente antes e os descritores são liberados pelo SO no exit. É o **mesmo padrão já existente e testado no caminho de scan** (ciclo 001, `test_sigint_exits_promptly_with_slow_probe`). Não identifico risco de segurança; registro como decisão consciente e consistente, não como falha.

---

## 8. Documentação (`README.md`)

Afirmações verificadas contra o código/execução:

| Alegação do README | Verificação | Estado |
|---|---|---|
| limite de 1024 endereços para blocos | execução real: `/8` rejeitado; `/22` (1022) aceito | OK |
| até 32 portas; padrão `22,80,443` | execução real: 33 portas → exit 2; ajuda mostra default | OK |
| `up` = aceita (`open`) ou recusada (`closed (RST)`) | cenários (b) e (c) | OK |
| portas em ordem; primeira resposta encerra o host | código + teste | OK |
| `unresponsive` não prova host inativo; firewall pode descartar | cenário (d) + redação | OK |
| stdout = hosts com resposta; resumo em stderr | redirecionamento de streams | OK |
| saída determinística na ordem do bloco | concorrência 1 vs 16 | OK |
| roadmap: item marcado "Concluído" | `discover` existe e funciona | OK |
| "Ainda não há ... scan de portas sobre um bloco CIDR" | verdadeiro (scan de portas continua sem CIDR) | OK |

Ressalvas:
- **REV-001 (P3):** a tabela de opções diz `target | IPv4, hostname ou CIDR com até 1024 endereços`, mas `expand_target` aplica `max_hosts` **apenas a blocos CIDR**; hostnames são resolvidos por `resolve_ipv4` sem qualquer limite. Demonstrado com resolver simulado retornando 1500 endereços: `expand_target` devolveu 1500 hosts sem erro (o caminho CIDR equivalente rejeita). O comportamento espelha o path de scan já existente (não é regressão introduzida aqui), mas contradiz a seção 10.1 do AGENTS.md e a redação do README (seção 15).
- **REV-004 (P3):** dois comportamentos do código não documentados no README: deduplicação silenciosa de portas repetidas (`--ports 80,443,80` → `(80, 443)`) e normalização de CIDR com host bits (`192.168.1.7/30` → `192.168.1.4/30`).

---

## 9. Achados novos (REV-xxx)

| ID | Título | Severidade | Confiança | Evidência |
|---|---|---|---|---|
| REV-001 | Limite de 1024 hosts não aplicado à resolução de hostname (`expand_target` → `resolve_ipv4` sem `max_hosts`); README documenta o limite como válido para hostname | P3 | Alta (reproduzido com resolver mockado: 1500 hosts aceitos) | seção 8 |
| REV-002 | `discover 0.0.0.0` (endereço único, sem CIDR) reporta "up" porque o Linux conecta o endereço não especificado ao localhost | P3 | Alta (executado: `0.0.0.0 up (TCP/9 closed (RST))`) | idem no scan existente: `main.py 0.0.0.0 -p 9` → `TCP/9: closed (0.0.0.0)` — **pré-existente, não é regressão** |
| REV-003 | Na saída por EMFILE/ENFILE, `_run_discovery` retorna 1 sem imprimir o resumo `N host(s) up out of M scanned`; o contador parcial deixa de ser reportado (resultados individuais continuam em stdout) | P3 | Alta (execução com `ulimit -n 24`) | seção 6 |
| REV-004 | README não documenta dedup de portas repetidas nem normalização de CIDR com host bits | P3 | Alta | seção 8 |

Nenhum achado P0/P1/P2. Nenhum novo bug funcional introduzido pelo incremento.

---

## 10. Aderência ao AGENTS.md

- **Seção 3.3 (QA):** testes cobrem unidade, integração, casos extremos, entradas inválidas, concorrência, TCP e CLI; revisor independente exercitado (este relatório).
- **Seção 4.1/4.2:** sequência de implementação cumprida (implementação → testes → execução → docs); nenhum teste removido para fazer a suíte passar.
- **Seção 8.2 (evidências):** `HostResult` carrega `evidence` obrigatório; `unresponsive` nunca afirma "down"; EMFILE não é mascarado como estado do alvo.
- **Seção 10.1 (limites):** timeout, concorrência limitada, bloqueio de blocos grandes — com a lacuna REV-001 para hostnames.
- **Seção 11 (CLI):** subcomando consistente, ajuda contextual, mensagens compreensíveis, exit codes coerentes (0/1/2), verboso, streams separados (automatizável).
- **Seção 13:** suíte executada e reportada com número real (176), baseline comparada (144), nenhum teste depende da Internet (loopback + mocks).
- **Seção 15:** README reflete o estado real, com as ressalvas REV-001/REV-004.
- **Seção 18:** `docs/evolution/CYCLE_002.md` apresenta resumo, arquivos, decisões, testes com resultado real, segurança, limitações e próximos passos; as verificações manuais declaradas no documento foram **reproduzidas por mim** e conferem (help, RST em loopback, listener efêmero, `/30`, TEST-NET-1, `/8`, `localhost`).

---

## 11. Correções incompletas

Nenhuma correção do ciclo anterior refere-se a este incremento. Itens pendentes do ciclo 001 seguem fora do escopo (ex.: política de `NETWORK_SCANNER_DB_PATH`, citada em `CYCLE_002.md` seção 7.5).

---

## 12. Conclusão geral

O incremento EVO-002 cumpre o que promete: comando `discover` funcional, semântica de alcançabilidade correta e conservadora (RST = up; silêncio = unresponsive com evidência), limites operacionais eficazes para blocos CIDR, concorrência limitada e verificada, determinismo de saída, tratamento de EMFILE e de SIGINT adequados, e 32 novos testes somados a uma suíte de 176 testes verde sem remoção ou enfraquecimento de testes. `main` intacta; escopo do diff confinado.

**Veredicto final: PARTIALLY_PASSED** (todas as áreas obrigatórias PASSED; Documentação PARTIALLY_PASSED por REV-001/REV-004; achados P3, sem bloqueio). Recomendação: aprovar o incremento e registrar REV-001..REV-004 como follow-ups de baixa prioridade — REV-001 idealmente no próximo ciclo (aplicar `max_hosts` também ao resultado de `resolve_ipv4`, ou restringir a redação do README ao que é garantido).

---

## 13. Limitações desta revisão

- Cenários que atravessam a Internet pública foram limitados a `192.0.2.1` (TEST-NET-1) e `localhost`, sem varreduras de terceiros.
- A verificação de "nenhum teste depende da Internet" foi feita por inspeção do código dos testes (mocks de `resolve_ipv4`/`getaddrinfo`, listeners em loopback) e pelo tempo de execução (3,3 s para 176 testes), não por isolamento de rede do host.
- O comportamento de `--concurrency` foi medido com instrumentação em processo (substituindo `main.discover_host`), não por medição de tráfego de rede.

---

*Relatório gerado pelo QA/Revisor independente. Nenhum arquivo fora de `docs/evolution/REVIEW_CYCLE_002.md` foi criado ou modificado por esta revisão. Arquivos temporários de validação em `/tmp/opencode` foram removidos.*
