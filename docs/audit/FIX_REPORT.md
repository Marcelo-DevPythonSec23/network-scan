# FIX_REPORT.md — Correções do ciclo de auditoria 001

**Projeto:** Network Scanner  
**Branch:** `audit/fix-cycle-001`  
**Base:** `main` (`06e63aa`)  
**HEAD final:** `e22d86e`  
**Data:** 2026-12-01  
**Status geral:** **COMPLETED** — 9 itens aprovados corrigidos; suíte final aprovada.

## Resumo

Foram implementadas as nove correções aprovadas em `MASTER_REPORT.md` §7.3. O lote
corrige o override do caminho do banco, permissões do SQLite, redirecionamentos do
download IANA, aviso de listeners expostos, documentação de portas privilegiadas e
amplificação UDP, exaustão de descritores, atraso no Ctrl+C e normalização de FQDN.

| Item | Achado original | Severidade | Status |
|---|---|---|---|
| 1 | SEC-001 — componentes `..` em `NETWORK_SCANNER_DB_PATH` | P1 | **FIXED** |
| 2 | SEC-002 — banco novo criado com permissões amplas | P2 | **FIXED** |
| 3 | SEC-003 / QA-010(a) — redirects IANA sem validação | P2 | **FIXED** |
| 4 | SEC-004 — bind não-loopback sem aviso | P2 | **FIXED** |
| 5 | SEC-005 — help de `--source-port` sem requisito de privilégio | P3 | **FIXED** |
| 6 | SEC-006 — risco de amplificação UDP não documentado | P3 | **FIXED** |
| 7 | SEC-008 / QA-010(b) — EMFILE/ENFILE sem orientação | P3 | **FIXED** |
| 8 | QA-001 / QA-010(c) — SIGINT atrasado pelos workers | P2 | **FIXED** |
| 9 | QA-003 / SEC-007 / QA-010(d) — ponto final de FQDN preservado | P3 | **FIXED** |

**Totais:** FIXED=9, PARTIALLY_FIXED=0, NOT_FIXED=0, BLOCKED=0.

## Branch e checkpoints

Nenhum push, PR, release, reset, stash ou alteração na branch `main` foi realizado.
Foram criados somente os commits locais abaixo:

```text
d31fc49 fix(security): reject parent components in database override [AUDIT-001 item 1]
61ff084 fix(security): create database with owner-only permissions [AUDIT-001 item 2]
954f8f2 fix(security): restrict IANA redirects to the same origin [AUDIT-001 item 3]
eddd55a fix(security): warn before non-loopback listener binds [AUDIT-001 item 4]
8cb4c8f docs(cli): explain privileged source port requirements [AUDIT-001 item 5]
f87597a docs(security): warn about UDP amplification risks [AUDIT-001 item 6]
9f9437a fix(cli): report file-descriptor exhaustion with actionable guidance [AUDIT-001 item 7]
6705339 fix(cli): exit immediately on scan interruption [AUDIT-001 item 8]
e22d86e fix(cli): normalize trailing-dot hostnames [AUDIT-001 item 9]
```

## Arquivos modificados

- `knowledge/database.py`: rejeição de `..` no override e criação do SQLite com modo
  `0600`.
- `knowledge/api.py`: opener com validação de redirects e da URL final da resposta.
- `CLI/parser.py`: help de `--source-port` e retorno do hostname normalizado.
- `main.py`: aviso de bind externo, tratamento de EMFILE/ENFILE e encerramento
  imediato de scans interrompidos.
- `README.md`: advertência sobre amplificação UDP e escopo autorizado.
- `tests/test_knowledge.py`: regressões de caminho, permissões e redirects; mocks
  adaptados ao opener.
- `tests/test_scanners.py`: regressões do help e da documentação UDP.
- `tests/test_targets.py`: regressões de bind, descritores, SIGINT e FQDN; mocks do
  executor adaptados ao ciclo de vida sem `with`.
- `docs/audit/FIX_REPORT.md`: este relatório, deliberadamente **untracked**, como
  exigido pelo plano.

### Diff stat final (`git diff main...audit/fix-cycle-001 --stat`)

```text
 CLI/parser.py           |  14 ++--
 README.md               |   4 ++
 knowledge/api.py        |  28 +++++++-
 knowledge/database.py   |  16 ++++-
 main.py                 |  57 +++++++++++----
 tests/test_knowledge.py | 144 ++++++++++++++++++++++++++++++--------
 tests/test_scanners.py  |  27 +++++++
 tests/test_targets.py   | 182 +++++++++++++++++++++++++++++++++++++++++++++---
 8 files changed, 414 insertions(+), 58 deletions(-)
```

## Correções detalhadas

### Item 1 — SEC-001: override do banco com `..` — FIXED

- **Descrição e causa raiz:** `default_database_path()` apenas expandia `~` e
  devolvia o caminho controlado por `NETWORK_SCANNER_DB_PATH`; componentes `..`
  podiam escapar do diretório aparentemente escolhido antes da criação do SQLite.
- **Reprodução/evidência original:** `SECURITY_AUDIT.md` registra que
  `/tmp/../outside.sqlite3` resultava em arquivo fora do diretório pretendido.
- **Arquivos e diff:** `knowledge/database.py` (+ validação lexical antes de qualquer
  `mkdir`/conexão) e `tests/test_knowledge.py` (+2 testes).
- **Solução:** inspecionar as formas crua, expandida e normalizada do caminho e
  rejeitar qualquer componente `..` com `ValueError` explícito. Overrides absolutos e
  relativos sem `..` continuam aceitos, preservando a interface aprovada.
- **Testes:**
  `test_environment_override_rejects_parent_components_without_creating_files`
  comprova o erro e a ausência tanto do arquivo quanto do diretório;
  `test_environment_override_accepts_absolute_and_relative_paths` comprova
  compatibilidade.
- **Riscos/efeitos colaterais:** caminhos anteriormente válidos contendo `..` agora
  são recusados intencionalmente. A regra é lexical, não uma sandbox completa contra
  symlinks; confinamento adicional exigiria nova decisão de interface.
- **Aceitação:** atendida — `..` é rejeitado sem criar arquivo; overrides normais
  continuam funcionando.

### Item 2 — SEC-002 / QA-010(e): permissões do banco — FIXED

- **Descrição e causa raiz:** `sqlite3.connect()` criava o arquivo usando o modo
  padrão afetado pela umask, podendo resultar em `0644`.
- **Reprodução/evidência original:** o auditor observou modo `0644` em banco novo.
- **Arquivos e diff:** `knowledge/database.py` (+4 linhas de criação explícita) e
  `tests/test_knowledge.py` (+1 teste com `stat`).
- **Solução:** antes da conexão, criar/abrir o arquivo com
  `os.open(path, os.O_RDWR | os.O_CREAT, 0o600)` e fechar o descriptor; o SQLite passa
  a operar sobre um arquivo novo já restrito ao proprietário.
- **Teste:** `test_new_database_file_has_owner_only_permissions` verifica
  `stat.S_IMODE(...) == 0o600`.
- **Riscos/efeitos colaterais:** a correção garante o modo na criação; não altera
  retroativamente permissões de bancos já existentes.
- **Aceitação:** atendida — arquivo novo com `0600`, confirmado por asserção real de
  `stat` e pela suíte.

### Item 3 — SEC-003 / QA-010(a): redirects IANA — FIXED

- **Descrição e causa raiz:** `urllib.request.urlopen` seguia redirects sem validar o
  destino antes da nova requisição nem a URL final.
- **Reprodução/evidência original:** revisão estática do fluxo padrão de redirects;
  faltavam testes para destino HTTP/host externo.
- **Arquivos e diff:** `knowledge/api.py` (+27/-1) e `tests/test_knowledge.py`
  (novas regressões e adaptação dos mocks de `urlopen` para o opener).
- **Solução:** `_IanaRedirectHandler.redirect_request` resolve URLs relativas e chama
  `_validate_iana_origin` antes de delegar ao `urllib`; somente HTTPS e hostname exato
  `www.iana.org` são aceitos. A URL final de `response.geturl()` é validada novamente.
  Destinos inválidos geram `KnowledgeSourceError`, sem silenciar a falha.
- **Testes:** `test_fetch_rejects_cross_origin_redirects` cobre HTTP localhost e host
  HTTPS estranho na resposta final;
  `test_redirect_handler_rejects_cross_origin_and_accepts_same_host` cobre a recusa
  antes do redirect e aceitação de caminho relativo no mesmo host. Os testes
  existentes de timeout, tamanho, `Content-Length` e parsing continuam aprovados.
- **Riscos/efeitos colaterais:** mirrors ou CDNs em outro host deixam de ser seguidos;
  isso é deliberado. O critério implementado é esquema+host, conforme o plano.
- **Aceitação:** atendida — mudança de esquema/host rejeitada com mocks, sem rede
  externa.

### Item 4 — SEC-004: bind não-loopback — FIXED

- **Descrição e causa raiz:** o parser aceitava `0.0.0.0` e demais endereços externos,
  mas `_run_communication` não informava a exposição antes de abrir o listener.
- **Reprodução/evidência original:** bind em `0.0.0.0` ocorria sem aviso.
- **Arquivos e diff:** `main.py` (+9 linhas) e `tests/test_targets.py` (+1 teste
  parametrizado para TCP/UDP).
- **Solução:** converter o endereço já validado com `IPv4Address` e, se
  `is_loopback` for falso, imprimir aviso claro em `stderr` antes de chamar a factory
  do listener. Nenhum mecanismo de autenticação/autorização foi alterado.
- **Teste:** `test_non_loopback_listeners_warn_before_binding` captura o conteúdo de
  `stderr` no instante do bind e verifica o aviso tanto em `listen` quanto em
  `udp-listen`.
- **Riscos/efeitos colaterais:** scripts que capturam `stderr` passam a receber uma
  linha adicional somente para binds não-loopback; o bind permanece permitido.
- **Aceitação:** atendida — aviso emitido antes do bind.

### Item 5 — SEC-005: portas de origem privilegiadas — FIXED

- **Descrição e causa raiz:** o comportamento do SO era válido, mas o help não explicava
  por que portas 1–1023 podiam falhar para usuários sem privilégio.
- **Arquivos e diff:** `CLI/parser.py` (help das opções TCP e UDP) e
  `tests/test_scanners.py` (+1 teste).
- **Solução:** documentar `root or CAP_NET_BIND_SERVICE` no help de `--source-port`,
  sem mudar faixa, parsing ou verificação de capacidades em runtime.
- **Teste:** `test_source_port_help_mentions_privileged_port_requirement` valida o help
  dos comandos aplicáveis.
- **Riscos/efeitos colaterais:** apenas texto de ajuda; nenhuma mudança operacional.
- **Aceitação:** atendida — requisito de privilégio explícito no help.

### Item 6 — SEC-006: amplificação UDP — FIXED

- **Descrição e causa raiz:** o README descrevia o datagrama vazio, mas não alertava
  que serviços DNS/NTP/memcached podem responder com tráfego desproporcional.
- **Arquivos e diff:** `README.md` (+4 linhas na seção de limitações) e
  `tests/test_scanners.py` (+1 teste documental).
- **Solução:** advertir sobre amplificação e exigir escopo explicitamente autorizado.
  Nenhum payload novo foi adicionado e o comportamento do probe não foi alterado.
- **Teste:** `test_readme_warns_about_udp_amplification_and_authorized_scope` confirma
  a presença da advertência e da orientação de escopo.
- **Riscos/efeitos colaterais:** nenhum em runtime; o risco operacional inerente ao
  probe UDP permanece e agora está visível ao operador.
- **Aceitação:** atendida — nota explícita incluída nas limitações.

### Item 7 — SEC-008 / QA-010(b): EMFILE/ENFILE — FIXED

- **Descrição e causa raiz:** exceções de workers eram apresentadas genericamente e um
  `OSError` lançado durante criação/submissão do executor escapava de `main()` com
  traceback. Não havia orientação para esgotamento de descritores.
- **Reprodução executada nesta continuação:**

  ```bash
  python3 -m unittest \
    tests.test_targets.MainTargetFlowTests.test_descriptor_exhaustion_has_actionable_error_without_traceback -v
  ```

  Antes do `except OSError` externo, as subexecuções `origin='submission'` para errno
  24 (EMFILE) e 23 (ENFILE) terminaram em `ERROR`, com `OSError` e traceback.
- **Arquivos e diff:** `main.py` (+17 linhas) e `tests/test_targets.py` (+62 linhas).
  O mock não utilizado de `main.scan_port` foi removido do teste.
- **Solução:** reconhecer EMFILE/ENFILE tanto em outcomes de workers quanto em
  exceções do fluxo do executor (incluindo submit), retornar status 1 e imprimir:
  `too many open files ... reduce --concurrency or increase ... (ulimit -n)`.
  Qualquer outro `OSError` é relançado.
- **Testes:**
  `test_descriptor_exhaustion_has_actionable_error_without_traceback` cobre os dois
  errnos e as duas origens, status, orientação e ausência de traceback;
  `test_other_oserror_during_scan_is_not_silenced` comprova que `EACCES` continua
  propagando.
- **Resultado do checkpoint:** `python3 -m unittest discover -s tests` → **125 testes
  em 0.612 s, OK**.
- **Riscos/efeitos colaterais:** o scan é abortado no primeiro esgotamento detectado,
  em vez de tentar todos os jobs; isso evita uma cascata de falhas. A simulação usa
  mocks determinísticos, não redução real do `ulimit` do processo de testes.
- **Aceitação:** atendida — mensagem acionável, sem traceback, para worker e submit.

### Item 8 — QA-001 / QA-010(c): SIGINT imediato — FIXED

- **Descrição e causa raiz:** havia duas esperas possíveis: o `with
  ThreadPoolExecutor` executava `__exit__`/`shutdown(wait=True)` ao propagar
  `KeyboardInterrupt`, antes do handler externo; mesmo após retorno 130, o hook
  `atexit` do módulo fazia join das threads não-daemon ainda em execução.
- **Reprodução executada:** o novo teste de subprocesso, com probe mockado dormindo
  30 s, falhou antes da correção com `subprocess.TimeoutExpired` após **5.0 s**.
  Uma primeira tentativa contendo somente `os._exit` no handler externo ainda falhou,
  evidenciando o `shutdown(wait=True)` do context manager.
- **Arquivos e diff:** `main.py` (ciclo de vida explícito do executor, shutdown
  assíncrono, mensagem com flush e `os._exit(130)`) e `tests/test_targets.py`
  (subprocesso de regressão e adaptação mínima dos mocks).
- **Solução:** substituir o `with` por `try/finally` com
  `shutdown(wait=False, cancel_futures=True)`, permitindo que a interrupção alcance o
  handler. O handler imprime `scan interrupted`, faz flush e termina imediatamente
  com `os._exit(130)`, evitando também o join no `atexit`.
- **Testes:** `test_sigint_exits_promptly_with_slow_probe` sincroniza com o início do
  probe, envia SIGINT real a um subprocesso, exige exit 130, mensagem sem traceback e
  elapsed <5 s (margem antirruído para CI). A medição final real foi **0.002 s**,
  portanto abaixo do requisito de 1 s. `test_scan_ctrl_c_exits_130_without_traceback`
  mocka `os._exit` para verificar o contrato sem encerrar o runner.
- **Resultado do checkpoint:** suíte completa → **126 testes em 0.789 s, OK**.
- **Riscos/efeitos colaterais:** `os._exit` deliberadamente não executa destructors,
  flush de outros buffers, handlers `atexit` ou cleanup transacional. Seu uso está
  restrito ao caminho de interrupção do scan, no qual prioridade é cancelamento
  imediato. Execuções normais e erros não relacionados preservam seus fluxos.
- **Aceitação:** atendida — exit 130, mensagem e encerramento medido em 0.002 s.

### Item 9 — QA-003 / SEC-007 / QA-010(d): FQDN com ponto final — FIXED

- **Descrição e causa raiz:** `_target()` usava uma cópia sem ponto final para validar,
  mas devolvia `value`, preservando a forma original em `args.target` e na saída.
- **Reprodução executada:** o novo teste falhou antes da correção com
  `AssertionError: 'a.b.' != 'a.b'`.
- **Arquivos e diff:** `CLI/parser.py` (+2/-2 neste item) e `tests/test_targets.py`
  (+2 testes). `discovery/dns.py` não foi alterado.
- **Solução:** devolver `hostname`, a forma já validada sem um único ponto final.
  Assim `a.b.` e `a.b`, bem como `exemplo.com.` e `exemplo.com`, produzem o mesmo
  target. A aceitação da sintaxe FQDN é mantida.
- **Decisão para IPv4:** `10.0.0.1.` permanece rejeitado. Após remover o ponto para a
  validação, quatro labels decimais continuam classificados como IPv4 aparente; o
  projeto não os reinterpreta como hostname DNS ambíguo. Essa decisão conserva a
  validação estrita de endereços numéricos exigida neste ciclo.
- **Testes:** `test_trailing_dot_hostname_is_normalized` e
  `test_trailing_dot_ipv4_remains_rejected`.
- **Resultado do checkpoint:** testes de targets → **6 testes, OK**; suíte completa →
  **128 testes em 0.820 s, OK**.
- **Riscos/efeitos colaterais:** a saída e o campo `target` passam a usar a forma
  normalizada, que é a mudança de interface aprovada. A resolução DNS permanece no
  resolver do SO.
- **Aceitação:** atendida — equivalência de targets normalizados comprovada.

## Testes e regressão

Comando final executado integralmente da raiz do repositório:

```bash
python3 -m unittest discover -s tests
```

Saída real capturada em `/tmp/opencode/audit-001-final-tests.txt`:

```text
....................................................................................................................SIGINT shutdown measured in 0.002s
...ERROR: port knowledge update failed: download failed
.........
----------------------------------------------------------------------
Ran 128 tests in 0.726s

OK
```

A linha `ERROR: port knowledge update failed: download failed` é a saída de logging
esperada do teste negativo `test_update_knowledge_failure_prints_error_and_returns_2`;
ela não representa falha da suíte, cujo resultado final foi `OK`. A baseline era 115
testes; o resultado final contém 128 testes, todos aprovados. `git diff --check` também
terminou sem erros.

Não houve varredura de hosts externos. Os novos testes usam mocks, arquivos temporários,
`127.0.0.1` apenas para parsing e um subprocesso cujo probe é mockado.

## Segurança

- O caminho do banco rejeita travessia lexical e novos bancos nascem com `0600`.
- Redirects IANA são limitados a HTTPS/`www.iana.org`, com verificação antes e depois.
- Listeners externos continuam disponíveis, mas sua exposição agora é explícita.
- Nenhuma dependência nova foi introduzida; permanece somente a biblioteca padrão.
- Falhas não classificadas não foram escondidas: demais `OSError` continuam propagando.
- Nenhuma autenticação, autorização, configuração sensível ou ambiente de produção foi
  alterado.

## Limitações e pendências

- A proteção de SEC-001 trata especificamente componentes `..`; não implementa
  confinamento completo por diretório nem defesa contra todos os cenários de symlink.
- Permissões de bancos preexistentes não são corrigidas automaticamente.
- O teste de descritores injeta EMFILE/ENFILE; não altera limites reais do SO.
- O encerramento abrupto em SIGINT sacrifica cleanup normal intencionalmente.
- Permanecem fora do lote aprovado: QA-002, QA-004, QA-005, QA-006, QA-007, QA-008 e
  QA-009, conforme `MASTER_REPORT.md` §7.4.
- A validação independente pelo `qa-validator` e a reauditoria dos componentes ainda
  devem ocorrer; este relatório não substitui essas etapas.

## Próximos passos e revisão humana

1. Executar validação independente na branch, incluindo a medição de SIGINT.
2. Revisar especificamente o uso deliberado de `os._exit(130)` e o shutdown assíncrono.
3. Decidir em ciclo futuro se overrides do banco devem ter confinamento mais forte e se
   permissões de arquivos antigos devem ser migradas.
4. Manter `docs/audit/` fora dos commits de código, conforme a governança do ciclo.

**Revisão humana necessária:** recomendada para a decisão de encerramento abrupto e
para os limites residuais de caminho/permissões; nenhum bloqueio impede a validação dos
nove critérios aprovados.

---

# CICLO 2 — VAL-001 / SEC-008 (item 7): exaustão de descritores na causa raiz

**Data:** 2026-12-01
**Branch:** `audit/fix-cycle-001` (HEAD do ciclo 1: `e22d86e`)
**Escopo autorizado:** exclusivamente o item 7 / SEC-008 (VAL-001), na causa raiz.
**Commit do ciclo 2:**
`fix(discovery): surface file-descriptor exhaustion instead of masking it as port state [AUDIT-001 item 7 ciclo 2]`

## Contexto (por que o ciclo 1 não fechou o item)

A validação independente (VAL-001) reproduziu, com `ulimit -n 10`, que a correção do
ciclo 1 era inalcançável nos probes reais: `discovery/tcp.py:33-39` e
`discovery/udp.py:44-50` convertiam **qualquer** `OSError` — inclusive EMFILE/ENFILE —
em `ScanResult(reason="socket_error")`. O handler acionável do `main.py` só age
sobre exceções propagadas, que nunca chegavam. Resultado reproduzido pelo validator:
todas as portas reportadas `unknown/socket_error`, **exit 0**, stderr vazio (nenhuma
mensagem de `--concurrency`/`ulimit`). O ciclo 2 trata a causa raiz, não o sintoma.

## Causa raiz

1. **Mascaramento semântico nos probes:** EMFILE/ENFILE descreve o **scanner**
   (processo sem descritores livres), não a **porta**. Converter em
   `unknown/socket_error` apresenta uma falha do próprio scanner como observação de
   rede, violando AGENTS.md §4.2 ("não esconda erros") e o princípio de evidências.
   Como o probe em si é quem consome/libera o socket, a exceção sempre reaparece
   para cada job: o relatório final diz "todas as portas desconhecidas" quando o
   diagnóstico real é "limite de descritores atingido".
2. **Handler correto, poréminalcançável:** o `main.py` do ciclo 1 já distingue
   outcome de worker com `errno in {EMFILE, ENFILE}` e exceções do fluxo de
   submissão/iteração do executor, retornando 1 com a mensagem acionável.

## Reprodução da falha (antes, código `e22d86e`, `main.py` real, sem mock)

```bash
# TCP
bash -c 'ulimit -n 10; python3 main.py 192.0.2.1 --concurrency 8 --timeout 1 -v; echo exit=$?'
```

Saída real (trecho):

```text
TCP/8080: unknown (192.0.2.1)
  reason: socket_error
  detail: OSError: [Errno 24] Too many open files
...
TCP/8443: unknown (192.0.2.1)
exit=0
```

UDP (`--mode udp`): idem — 7 portas `open|filtered` (timeout legítimo) e 3 portas
`unknown` mascarando EMFILE; **stderr vazio; exit 0**. Destino `192.0.2.1`
(TEST-NET-1, descarte; nenhum host real contatado).

## Correção implementada (causa raiz)

- **`discovery/tcp.py` e `discovery/udp.py`:** na cláusula genérica
  `except OSError`, EMFILE/ENFILE são identificados por errno e **relançados**
  (`raise`), preservada a conversão dos demais `OSError` em
  `ScanResult(reason="socket_error")`. A decisão está documentada no código
  (comentário + docstring), com referência a AGENTS.md §4.2 e ao contrato do probe.
- **`main.py`:** nenhuma mudança de lógica foi necessária — os dois caminhos já
  existiam e foram **verificados** com exceções reais subindo dos probes
  (ver evidência abaixo): (a) exceção como outcome do worker
  (`future.result()` → `yield host, port, exc` → `main` imprime a mensagem e
  retorna 1) e (b) exceção na submissão/iteração (`executor.submit` →
  `except OSError` do `main`). O isolamento das demais exceções foi mantido
  (EACCES continua propagando; ver teste do ciclo 1). Única alteração: docstring
  de `_run_probe_jobs` corrigida, que afirmava incorretamente que "todos os erros
  esperados já são convertidos pelos probes".

## Arquivos modificados

| Arquivo | Mudança |
|---|---|
| `discovery/tcp.py` | +`errno`; `_FILE_DESCRIPTOR_ERRNOS` documentado; re-raise de EMFILE/ENFILE no `except OSError`; docstring |
| `discovery/udp.py` | idem (cobre criação do socket, `send` e `recvfrom`) |
| `main.py` | docstring de `_run_probe_jobs` (contrato real; sem mudança de lógica) |
| `tests/test_scanners.py` | `DescriptorExhaustionProbeTests` (5 testes) |
| `tests/test_targets.py` | 4 testes de plumbing + 1 teste de subprocesso com `RLIMIT_NOFILE` real |

## Testes criados (vermelhos antes, verdes depois)

- **`tests/test_scanners.py::DescriptorExhaustionProbeTests`** (5):
  `test_tcp_probe_reraises_descriptor_exhaustion` (EMFILE e ENFILE),
  `test_tcp_probe_keeps_reporting_other_socket_errors_as_port_state` (ENETUNREACH
  preserva `unknown/socket_error`), `test_udp_probe_reraises_descriptor_exhaustion_on_socket_creation`,
  `test_udp_probe_reraises_descriptor_exhaustion_during_send`,
  `test_udp_probe_keeps_reporting_other_socket_errors_as_port_state` (EHOSTUNREACH).
- **`tests/test_targets.py`** (5):
  - `test_descriptor_exhaustion_surfaces_actionable_error_under_real_fd_limit` —
    **condição real, sem mock:** subprocesso de `python3 main.py 192.0.2.1
    --concurrency 8 --timeout 1` com `RLIMIT_NOFILE=10` aplicado via
    `resource.setrlimit` em `preexec_fn`, modos `tcp` e `udp` (subTest), banco de
    conhecimento em diretório temporário (hermético). Asserta: exit code 1,
    mensagem em stderr com `too many open files`, `reduce --concurrency` e
    `ulimit -n`, ausência de traceback e ausência de `socket_error` no stdout.
  - `test_main_surfaces_worker_descriptor_exhaustion_from_real_probe` e
    `test_main_surfaces_submission_descriptor_exhaustion_from_generator` —
    cobrem os dois caminhos do `main` com `_run_probe_jobs`/executor reais.
  - `test_probe_jobs_yields_descriptor_exhaustion_from_real_worker` e
    `test_probe_jobs_lets_submission_descriptor_exhaustion_propagate` — contrato
    do gerador.
- Os testes mockados do ciclo 1 (`test_descriptor_exhaustion_has_actionable_error_without_traceback`,
  `test_other_oserror_during_scan_is_not_silenced`) foram mantidos intactos.

### Evidência RED (código pré-correção)

Exportação do commit `e22d86e` via `git archive` para `/tmp/opencode/redcheck`
(sem tocar no repositório), com os arquivos de teste novos copiados:

```text
=== RED CHECK: pre-fix code + new tests ===
FAIL: test_udp_probe_reraises_descriptor_exhaustion_during_send ... AssertionError: OSError not raised
FAIL: test_udp_probe_reraises_descriptor_exhaustion_on_socket_creation ... AssertionError: OSError not raised
Ran 5 tests ... FAILED (failures=4)
```

```text
=== RED CHECK: subprocess with real ulimit (pre-fix) ===
FAIL: ... (mode='udp') AssertionError: 0 != 1
FAIL: ... (mode='tcp') AssertionError: 0 != 1
```

(Os 5 testes de "preservação" e os 4 de plumbing passam nos dois estados — os
primeiros travam o comportamento preservado; os últimos travam o contrato do
gerador, que independe da mudança dos probes.)

### Evidência GREEN (após a correção, `main.py` real)

```bash
bash -c 'ulimit -n 10; python3 main.py 192.0.2.1 --concurrency 8 --timeout 1; echo exit=$?'
```

```text
TCP/22: unknown (192.0.2.1)        # timeouts legítimos dos probes que obtiveram socket
...
TCP/3389: unknown (192.0.2.1)
# stderr:
error: too many open files during scan; reduce --concurrency or increase the file descriptor limit (ulimit -n)
exit=1
```

UDP (`--mode udp`): 7× `UDP/..: open|filtered` (timeout real), mesma mensagem em
stderr, **exit=1**. Sanidade de operação normal preservada:
`python3 main.py 127.0.0.1 -p 9 --timeout 1` → `TCP/9: closed (127.0.0.1)`, exit 0.

### Suíte completa

```bash
python3 -m unittest discover -s tests
```

```text
......................................................................................................................................SIGINT shutdown measured in 0.003s
...ERROR: port knowledge update failed: download failed
.........
---------------------------------------------------------------------
Ran 138 tests in 3.060s

OK
```

Baseline do ciclo 1: 128 testes. Ciclo 2: **138 testes, todos aprovados**
(128 + 5 probes + 4 plumbing + 1 subprocesso). A linha `ERROR: port knowledge
update failed` é saída de logging de um teste negativo conhecido, sem falha.
`git diff --check` limpo.

## Decisões técnicas

1. **Re-raise em vez de categorização alternativa:** não foi criado um novo
   `reason` (ex.: "descriptor_exhaustion") porque o `ScanResult` modela o estado
   da porta. Um errno do scanner não é estado de porta; relançar mantém o modelo
   honesto e entrega a falha a quem pode orientar a ação (o orquestrador),
   alinhado a AGENTS.md §4.2 e §8 (evidência ≠ suposição).
2. **`main.py` intacto na lógica:** o tratamento acionável do ciclo 1 cobre os
   dois caminhos exigidos; alterá-lo seria refactor sem necessidade. A correção
   de causa raiz é nos probes; o docstring do gerador foi ajustado para não
   afirmar algo falso sobre o contrato dos probes.
3. **Sem alteração de interface pública:** `scan_port`/`scan_udp_port` mantêm
   assinatura e semântica para todos os outros erros; apenas EMFILE/ENFILE
   deixam de ser convertidos. Nenhum módulo de autenticação/autorização ou
   configuração sensível foi tocado.

## Riscos e efeitos colaterais

- **Aborto no primeiro esgotamento detectado:** o scan para no primeiro
  EMFILE/ENFILE (decisão do ciclo 1, preservada), em vez de tentar todos os
  jobs; evita cascata de falhas e resultados falsos de "porta desconhecida".
- **Probes em voo:** ao abortar, `shutdown(wait=False, cancel_futures=True)` é
  chamado; probes já iniciados (com timeout) podem atrasar a saída em no máximo
  o timeout configurado — mesmo comportamento da interrupção, já documentado.
- **ENETUNREACH/EHOSTUNREACH etc.** continuam virando `unknown/socket_error`
  (ver testes) — nenhuma regressão para erros que **são** da porta/rota.
- Chamadores terceiros dos probes (fora do CLI) que hoje esperavam ScanResult
  para qualquer OSError passam a receber exceção em EMFILE/ENFILE; dentro do
  repositório o único chamador é `main`, que trata. Documentado no docstring.

## Status final do item

- **Item 7 / SEC-008 (VAL-001): FIXED** — causa raiz tratada nos dois probes,
  caminhos verificados em `main.py`, regressão com condição real (`RLIMIT_NOFILE`)
  e mockada, suíte 138/138 OK.

## Limitações e pendências

- O teste de condição real fixa `RLIMIT_NOFILE=10` no subprocesso: pressupõe
  sistema POSIX com o módulo `resource` (a suíte já depende de POSIX via
  `select`/`signal`). A exaustão é determinista porque os probes para
  `192.0.2.1` (descarte) seguram sockets até o timeout com 8 workers.
- A mensagem de orientação cobre `--concurrency` e `ulimit -n`; não há ainda
  negociação automática de limite nem retry/backoff — fora do escopo aprovado.
- Revalidação independente pelo `qa-validator` permanece como próximo passo.

---

# CICLO 3 — SEC-014/SEC-015: symlink e percent-encoding no override do banco

**Data:** 2026-12-01
**Branch:** `audit/fix-cycle-001` (HEAD do ciclo 2: `7a7cd65`)
**Escopo autorizado:** exclusivamente SEC-014 (P2) e SEC-015 (P3), ambos derivados
de SEC-001 e confirmados pela reauditoria (`SECURITY_AUDIT.md` §8.2).

## Contexto

A proteção do ciclo 1 rejeita componentes `..` literais, mas é **lexical**:
`os.path.normpath` e `Path.expanduser()` não resolvem symlinks, e sequências
URL-encoded (`..%2f`, `..%5c`) passam sem inspeção. A reauditoria classificou
SEC-001 como PARTIALLY_MITIGATED e abriu os dois achados deste ciclo.

## SEC-014 — escape via symlink (P2)

- **Causa raiz:** `default_database_path()` devolvia o caminho expandido sem
  consultar o filesystem. Um override cujo componente final (ou cujo diretório
  pai imediato) seja um symlink redireciona a criação do SQLite — feita com
  `os.open(..., O_CREAT, 0o600)` em `KnowledgeDatabase.__init__` — para o alvo
  do link, fora do diretório aparentemente escolhido.
- **Reprodução executada ANTES (ambiente real, sem mock):**

  ```bash
  mkdir -p /tmp/opencode/ciclo3/safe /tmp/opencode/ciclo3/target
  ln -s /tmp/opencode/ciclo3/target/real.sqlite3 /tmp/opencode/ciclo3/safe/link.sqlite3
  NETWORK_SCANNER_DB_PATH=/tmp/opencode/ciclo3/safe/link.sqlite3 python3 -c \
    "from knowledge.database import KnowledgeDatabase; KnowledgeDatabase()"
  # saída real: "DB opened at /tmp/opencode/ciclo3/safe/link.sqlite3", exit=0
  # resultado: /tmp/opencode/ciclo3/target/real.sqlite3 CRIADO (28672 bytes, 0600)
  ```

  O banco nasceu em `target/`, não em `safe/` — escape confirmado.
- **Reprodução executada DEPOIS (mesmo comando):**

  ```text
  ValueError: NETWORK_SCANNER_DB_PATH must not be a symbolic link
  exit=1
  ```

  e `ls` de `target/` depois da tentativa: vazio — nenhum arquivo criado.
- **Solução:** nova helper `_reject_symlinked_override()` em
  `knowledge/database.py`, chamada dentro de `default_database_path()` antes de
  qualquer `mkdir`/`os.open`, que rejeita com `ValueError` (mesmo tipo de erro
  já usado pelo ciclo 1) quando:
  1. o componente final do override é symlink (`os.path.islink`), inclusive
     symlink pendente/dangling; ou
  2. o diretório pai imediato **existe** e é symlink
     (`os.path.lexists` + `os.path.islink`).
- **Decisão explícita — sem `realpath` do caminho completo:** resolver o path
  inteiro rejeitaria overrides legítimos em sistemas cujo prefixo é symlink
  (`/tmp` e `/var` no macOS, usados pelos testes). Por isso a inspeção é
  restrita ao folha e ao pai imediato.
- **Decisão explícita — allowlist de diretório base NÃO implementada:** confinar
  o override a `~/.network-scanner/` (ou `XDG_DATA_HOME`) mudaria o comportamento
  documentado para overrides absolutos legítimos
  (`NETWORK_SCANNER_DB_PATH=/custom/path/db.sqlite3`, registrado como
  intencionalmente aceito em VAL-003). Essa mudança está **reservada para
  aprovação humana** e não foi feita aqui. A ressalva está registrada no
  docstring de `default_database_path()` e de `_reject_symlinked_override()`.
- **Risco residual conhecido:** symlink em ancestral **intermediário** (acima do
  pai imediato), com o pai ainda inexistente, continua fora da inspeção lexical —
  `mkdir(parents=True)` criaria o diretório através do link. A cobertura total
  exige resolução real + allowlist, que é justamente a decisão reservada acima.

## SEC-015 — sequências URL-encoded `..%2f` / `..%5c` (P3)

- **Causa raiz:** a validação só comparava componentes de path; `%2f`/`%5c` não
  são decodificados e `..%2f` não é igual a `..`, portanto a sequência passava e
  gerava um arquivo com nome deformado.
- **Reprodução executada ANTES:**

  ```bash
  NETWORK_SCANNER_DB_PATH=/tmp/opencode/ciclo3/safe/..%2f..%2fescaped.sqlite3 \
    python3 -c "from knowledge.database import KnowledgeDatabase; KnowledgeDatabase()"
  # saída real: "DB opened at /tmp/opencode/ciclo3/safe/..%2f..%2fescaped.sqlite3", exit=0
  # resultado: arquivo ..%2f..%2fescaped.sqlite3 criado
  ```
- **Reprodução executada DEPOIS (mesmo comando):**

  ```text
  ValueError: NETWORK_SCANNER_DB_PATH must not contain URL-encoded path separators ('%2f' or '%5c')
  exit=1
  ```
- **Solução:** `_reject_percent_encoded_separators()` rejeita o valor do override
  quando contém `%2f` ou `%5c`, case-insensitive (`%2F`, `%5C` também barrados),
  com `ValueError` claro. Um `%` fora dessas sequências continua aceito.

## Arquivos modificados

| Arquivo | Mudança |
|---|---|
| `knowledge/database.py` | +`_reject_percent_encoded_separators`, +`_reject_symlinked_override`; chamadas em `default_database_path()` antes de qualquer I/O; docstrings com as ressalvas de symlink/allowlist |
| `tests/test_knowledge.py` | 6 novos testes em `DatabasePathTests` |

Nenhuma interface pública foi alterada: `default_database_path()` e
`KnowledgeDatabase.__init__` mantêm assinatura e semântica; apenas entradas
inválidas passam a ser recusadas. Nenhum módulo de autenticação/autorização,
configuração sensível ou código de scan foi tocado.

## Testes criados (RED antes, GREEN depois)

| Teste | Cenário |
|---|---|
| `test_environment_override_rejects_symlinked_database_file` | leaf symlink → `ValueError`, arquivo-alvo **não** criado |
| `test_environment_override_rejects_dangling_symlinked_database_file` | leaf symlink pendente → rejeitado |
| `test_environment_override_rejects_symlinked_parent_directory` | pai imediato symlink → rejeitado; nada criado no destino (assert de `iterdir`) |
| `test_environment_override_accepts_path_without_symlinks` | tempdir real, sem symlink → aceito, `db.path` conferido |
| `test_environment_override_accepts_percent_character_outside_separators` | `%` fora de `%2f`/`%5c` → aceito (contra sobre-bloqueio) |
| `test_environment_override_rejects_percent_encoded_traversal` | `..%2f..%2f`, `..%2F..%2F`, `..%5c`, `..%5C` → rejeitados |

### Evidência RED (código do HEAD `7a7cd65` via `git archive`, testes novos copiados)

```text
Ran 9 tests ... FAILED (failures=7)
FAIL: test_environment_override_rejects_dangling_symlinked_database_file ... AssertionError: ValueError not raised
FAIL: test_environment_override_rejects_percent_encoded_traversal (encoded='..%2f..%2f') ... AssertionError: ValueError not raised
FAIL: test_environment_override_rejects_percent_encoded_traversal (encoded='..%2F..%2F') ... AssertionError: ValueError not raised
FAIL: test_environment_override_rejects_percent_encoded_traversal (encoded='..%5c') ... AssertionError: ValueError not raised
FAIL: test_environment_override_rejects_percent_encoded_traversal (encoded='..%5C') ... AssertionError: ValueError not raised
FAIL: test_environment_override_rejects_symlinked_database_file ... AssertionError: ValueError not raised
FAIL: test_environment_override_rejects_symlinked_parent_directory ... AssertionError: ValueError not raised
```

Os dois testes de aceitação (`without_symlinks`,
`percent_character_outside_separators`) passam nos dois estados, como esperado:
são controles negativos que travam a ausência de sobre-bloqueio.

### Evidência GREEN e regressão (repositório, branch `audit/fix-cycle-001`)

```bash
python3 -m unittest discover -s tests
```

```text
....................................................................................................................................SIGINT shutdown measured in 0.003s
...ERROR: port knowledge update failed: download failed
.........
----------------------------------------------------------------------
Ran 144 tests in 3.192s

OK
```

Baseline do ciclo 2: 138 testes. Ciclo 3: **144 testes, todos aprovados**
(138 + 6 novos). A linha `ERROR: port knowledge update failed: download failed`
é saída de logging de teste negativo conhecido; resultado da suíte: `OK`.
`git diff --check` sem erros. Verificações manuais adicionais: reabertura de
banco pré-existente (arquivo regular) continua aceita e `..` literal continua
rejeitado. Nenhuma varredura em hosts externos.

## Riscos e efeitos colaterais

- Overrides legítimos que apontavam para um symlink de banco (ex.: link de
  compatibilidade pré-existente) passam a ser recusados; o operador deve apontar
  para o caminho real.
- Symlinks em prefixos do sistema (`/tmp` no macOS) **não** causam falso
  positivo, porque só folha e pai imediato são inspecionados.
- Symlink em ancestral intermediário permanece possível (documentado acima);
  cobertura total depende da allowlist reservada para aprovação humana.
- Rejeição de `%2f`/`%5c` é defensiva: em Unix essas sequências não criavam
  escape real, apenas nomes de arquivo inválidos.

## Status

- **SEC-014: FIXED**
- **SEC-015: FIXED**
- **Necessidade de revisão humana:** SIM, para a decisão de confinamento do
  override a um diretório base (allowlist), que permanece fora do escopo aprovado.

## Commit do ciclo 3

`fix(knowledge): reject symlinked and percent-encoded database override paths [AUDIT-001 ciclo 3]`
