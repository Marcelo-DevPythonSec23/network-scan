# VALIDATION_CYCLE_005 — QA Validator Independente (EVO-005 HTTP/HTTPS)

## 1. Escopo e rastreabilidade

- **Data (UTC):** 2026-12-01 (execução local)
- **Workspace:** `/home/marcelo/projetos/scan`
- **Branch validada:** `evolution/cycle-005`
- **HEAD validado:** `d68913f feat(http): observe HTTP/HTTPS response heads [EVO-005]`
- **Base declarada:** `9945498` (`evolution/cycle-004`)
- **`main` intacta:** `06e63aa66cdbe8968de9527ddbe1b40497769ca9` (`origin/main, main`)
- **Estado Git:** working tree com `?? AGENTS.md` e `?? docs/` (untracked, fora do commit) — confirmado por `git status --short`.
- **Política:** modo somente leitura em código/testes/README; única escrita em `docs/evolution/VALIDATION_CYCLE_005.md`; sem correções.
- **Restrições atendidas:** testes de rede apenas em loopback `127.0.0.1`; uso de `/tmp/opencode`; limpeza de temporários criada por esta validação.

## 2. Evidências de integridade Git

### Comandos

```bash
git -C /home/marcelo/projetos/scan branch --show-current
git -C /home/marcelo/projetos/scan log --oneline -5
git -C /home/marcelo/projetos/scan status --short
git -C /home/marcelo/projetos/scan diff --stat 9945498..d68913f
git -C /home/marcelo/projetos/scan log --oneline --decorate -2 main
git -C /home/marcelo/projetos/scan rev-parse main
git -C /home/marcelo/projetos/scan diff --name-only 9945498..d68913f | sort
git -C /home/marcelo/projetos/scan diff 9945498..d68913f -- tests/ | grep -E '^[-+]' | grep -v '^+++|^---|^@@' | head
```

### Saídas relevantes

- Branch: `evolution/cycle-005`
- HEAD: `d68913f feat(http): observe HTTP/HTTPS response heads [EVO-005]`
- Status: `?? AGENTS.md`, `?? docs/`
- Diff stat 9945498..d68913f: `CLI/parser.py | 67 ++++++-`, `README.md | 71 +++++++-`, `fingerprint/http.py | 412 ++++++++++++++++++++++++++++++++++++++++++`, `main.py | 124 +++++++++++++`, `tests/test_http.py | 502 ++++++++++++++++++++++++++++++++++++++++++++++++++++`, total `5 files changed, 1163 insertions(+), 13 deletions(-)`
- Arquivos no commit: `CLI/parser.py`, `README.md`, `fingerprint/http.py`, `main.py`, `tests/test_http.py` — `docs/` e `AGENTS.md` fora do commit.
- Main: `06e63aa66cdbe8968de9527ddbe1b40497769ca9`.
- `git diff 9945498..d68913f -- tests/` mostrou apenas adições (novo `tests/test_http.py`); nenhum teste existente removido/afrouxado no diff.

## 3. Execução de testes

### 3.1 Suíte completa

```bash
cd /home/marcelo/projetos/scan && python3 -m unittest discover -s tests
```

Saída (tail): `Ran 269 tests in 6.247s` / `OK`.

### 3.2 Testes HTTP

```bash
cd /home/marcelo/projetos/scan && python3 -m unittest -v tests.test_http
```

Saída (tail): `Ran 33 tests in 1.186s` / `OK`. Casos incluem parser, modelo, TLS context, parse_response_head, read_head, validate_path, loopback observed/redirect/non-http, falhas (refused/timeout/EMFILE/invalid path/TLS), e fluxo CLI.

**Contagem real:** 269 testes totais, 33 HTTP, todos OK. Compatível com declaração do incremento.

## 4. Validação funcional (loopback)

### 4.1 HTTP observado com `-v`

Comando:
```bash
python3 main.py http 127.0.0.1 --ports <porta_http_server> --timeout 2 -v
```

Evidência (resumo):
- `rc=0`
- stdout: `HTTP/<porta>: 200 OK (127.0.0.1) - HEAD / HTTP/1.0; HTTP 200 OK`
- headers exibidos: `Server`, `Date`, `X-Test: hello`, `Content-Type: text/plain`
- limitações: `redirects are not followed`, `response body is not read (HEAD request)`
- stderr: contém `INFO: observing HTTP/http on 127.0.0.1` e `1 HTTP response(s) observed out of 1 probed`

### 4.2 Ordem determinística

Dois probes, uma porta aberta e outra fechada (127.0.0.1):
- Ordem `[aberta, fechada]`: saída preservou ordem `200 OK` depois `unreachable (connection refused (RST))`; resumo `1 HTTP response(s) observed out of 2 probed`.
- Ordem `[fechada, aberta]`: saída preservou ordem `unreachable` depois `200 OK`; mesmo resumo.
- `rc=0` em ambos.

## 5. Fronteiras / parser / CLI

| Caso | rc | Evidência observada | Resultado |
|---|---:|---|---|
| `http --help` | 0 | Mostra descrição, `--scheme {http,https}`, defaults 80/443, path max 2048, timeout max 30, concurrency 1-128, `-v` | PASSED |
| `--scheme ftp` | 2 | `invalid choice: 'ftp' (choose from 'http', 'https')` | PASSED |
| `--ports 0` | 2 | `port must be between 1 and 65535` | PASSED |
| `--ports 65536` | 2 | `port must be between 1 and 65535` | PASSED |
| `--ports ""` (vazio) | 2 | `ports must be a comma-separated list of port numbers` | PASSED |
| `--ports 33` | 0 | probe executado; `0 HTTP response(s) observed out of 1 probed` (porta fechada em loopback) | PASSED (parse aceito) |
| `--timeout 31` | 2 | `timeout must be at most 30 seconds` | PASSED |
| `--timeout 30 --ports 9` | 0 | aceito; `0 HTTP response(s) observed out of 1 probed` | PASSED |
| `--concurrency 129` | 2 | `concurrency must be between 1 and 128` | PASSED |
| target `::1` | 2 | `target must be an IPv4 address or hostname; URLs and IPv6 are not accepted` | PASSED |
| target `http://example.com` | 2 | mesma mensagem de rejeição de URL/IPv6 | PASSED |
| `--path no-slash --ports 9 --timeout 1` | 0 | `HTTP/9: error (127.0.0.1) - invalid request: path must start with '/'`; resumo 0/1 | PASSED |
| `--path '/has space' --ports 9 --timeout 1` | 0 | `HTTP/9: error (127.0.0.1) - invalid request: path must contain only printable ASCII without spaces (percent-encode spaces)`; resumo 0/1 | PASSED |
| `--ports <p>,<p>` (dedup) | 0 | apenas 1 resultado e `1 HTTP response(s) observed out of 1 probed` | PASSED |

**Observação "sem conectar" para path inválido:** `fingerprint/http.py` valida `path` via `_build_request`/`validate_path` antes de `_connect`; em caso de `ValueError` retorna `HttpObservation(..., state="error", evidence=invalid request...)` sem abrir socket. Evidência por código + comportamento observado (exit 0, erro de request).

## 6. HTTPS / TLS (mock + código + testes existentes)

Não foi usado certificado real. Evidência por inspeção/mocks e testes existentes (`tests.test_http.TlsContextTests`, `ObserveFailureTests.test_https_observation_records_tls_and_limitation`).

- `_connect` cria contexto com `ssl.create_default_context()`, define `context.check_hostname = False` e `context.verify_mode = ssl.CERT_NONE`. Confirmado por código e mock.
- SNI hostname: mock com `server_hostname='example.com'` resultou em `server_hostname` passado ao `wrap_socket` = `'example.com'`; `check_hostname False`; `verify_mode_none True`.
- IP literal não vira SNI: `server_hostname='93.184.216.34'` resultou em `server_hostname=None` no `wrap_socket`.
- `TlsObservation` registrada com versão/cifra/SHA-256 (mock: `TLSv1.3`, `TLS_AES_256_GCM_SHA384`, digest SHA-256). 
- Limitação declarada em código: `_TLS_LIMITATION = "HTTPS certificate chain is not validated"`; incluída em limitações HTTPS. `http --help` também declara "TLS certificate chains are not validated".
- `tests/test_http.py` cobre `CERT_NONE`, `check_hostname False`, SNI hostname, IP sem SNI, e limitação em observação HTTPS simulada.

## 7. Honestidade comportamental

| Verificação | Evidência | Resultado |
|---|---|---|
| Porta não infere esquema | CLI exige `--scheme`; default http. `main._run_http` usa `tls=scheme == "https"`. `observe_http` recebe `tls` explícito; não há comparação de porta com 80/443 para decidir esquema. | PASSED |
| `unreachable`/`error` não carregam status | `HttpObservation.__post_init__`: `unreachable` rejeita status; `observed` exige status. Testes de modelo cobrem. Observações reais de refused mostraram `unreachable` sem status. | PASSED |
| Redirect reportado, não seguido | Servidor 302 em loopback: `HTTP/<p>: 302 Found ... header: Location: /next`; limitações incluem `redirects are not followed`; não houve segunda requisição. | PASSED |
| Corpo não lido | `_read_head` para em `\r\n\r\n`/`\n\n` e limita a `MAX_HTTP_RESPONSE_BYTES`; comentário no código diz que corpo de HEAD não é retido. Teste com servidor enviando corpo após cabeçalho: `state observed status 200`, `body_leaked False`. Limitação explícita: `response body is not read (HEAD request)`. | PASSED |

## 8. Segurança de saída e limites

- **ESC/CR/LF em cabeçalhos:** servidor raw enviou `X-Bad: ok\x1b[31mBAD` e `X-CR: a\r b`. Saída `-v` mostrou `header: X-Bad: ok\x1b[31mBAD` escapado como `\x1b` (repr confirmou) e `X-CR: a\x0d b`; `has_real_esc False`. `main.py` usa `_safe_terminal_text` para headers/evidence/TLS/limitations.
- **Limite 64 KiB:** `MAX_HTTP_RESPONSE_BYTES == 65536`; `_read_head` com socket que nunca termina retornou `65536` bytes.
- **Limite 64 cabeçalhos:** `MAX_HTTP_HEADERS == 64`; `parse_response_head` com 80 headers retornou `64`.

## 9. Regressões

| Comando | rc | Evidência | Resultado |
|---|---:|---|---|
| `python3 main.py 127.0.0.1 -p 9 --timeout 1 -m tcp` | 0 | `TCP/9: closed (127.0.0.1)` | PASSED |
| `python3 main.py 127.0.0.1 -p 9 --timeout 1 -m udp` | 0 | `UDP/9: closed (127.0.0.1)` | PASSED |
| `python3 main.py discover 127.0.0.1 --ports 9 --timeout 1` | 0 | `1 host(s) up out of 1 scanned` | PASSED |
| `python3 main.py services 127.0.0.1 --ports 9 --timeout 1` | 0 | `0 service(s) identified out of 1 probed` | PASSED |
| `python3 main.py profiles list` com `HOME=/tmp/opencode/tmp*` | 0 | listou `database/default/mail/web` com contagens; DB temporária removida | PASSED |
| Suíte completa | 0 | `Ran 269 tests ... OK` | PASSED |

**Nota:** uma tentativa inicial de regressão usou sintaxe equivocada `main.py scan ...` (não existe subcomando scan); corrigida para sintaxe real do CLI. Não é defeito do produto.

## 10. Documentação

### README.md
- Presente: comando `http` em estado atual, seção "Observações HTTP/HTTPS", arquitetura inclui `fingerprint/http.py`, limitações cobrem esquema explícito/sem redirect/sem corpo/sem validação de cadeia TLS, testes mencionam 33 testes HTTP, roadmap marca HTTP/HTTPS como concluído.
- Consistência com código: defaults, limites e limitações batem com `CLI/parser.py` e `fingerprint/http.py`.

### CYCLE_005.md
- Declara base/branch, mapeamento AGENTS, decisões técnicas, arquivos, 269 testes/33 novos, limitações e próximos passos. Consistente com diff e execução observada.

**Divergências relevantes:** nenhuma bloqueadora encontrada. Observação menor: CYCLE_005 registra execução em 5.791s e esta validação observou 6.247s/1.186s — variação ambiental aceitável.

## 11. Achados (VAL5-xxx)

Nenhum achado P0-P3 identificado nesta validação independente. Não houve regressão observada, nem evidência de contrato violado nas áreas verificadas.

## 12. Veredito por área

| Área | Estado | Evidência |
|---|---|---|
| Integridade Git / escopo do commit | PASSED | branch/log/status/diff-stat/rev-parse main; docs/AGENTS untracked |
| Testes (suíte + HTTP) | PASSED | 269 OK; 33 OK; diff tests só adições |
| Funcional HTTP loopback | PASSED | 200 OK, headers, summary stderr, -v |
| Determinismo/ordem | PASSED | duas portas em ordens inversas preservam ordem de submissão |
| Fronteiras parser/CLI | PASSED | help, ftp, 0/65536/vazio/33, timeout 31/30, concurrency 129, IPv6/URL, path inválido, dedup |
| HTTPS/TLS (mocks/testes/código) | PASSED | CERT_NONE, check_hostname False, SNI hostname, IP sem SNI, limitação documentada |
| Honestidade comportamental | PASSED | esquema explícito, unreachable/error sem status, redirect não seguido, corpo não lido |
| Segurança de saída/limites | PASSED | ESC/CR/LF escapados, 64KiB, 64 headers |
| Regressões | PASSED | scan tcp/udp, discover, services, profiles temp DB, suíte completa |
| Documentação | PASSED | README e CYCLE_005 consistentes com código |

## 13. Veredito global

**PASSED**

Justificativa: o incremento EVO-005 atende aos contratos verificados neste ciclo, com evidência executada para testes, fluxo HTTP loopback, fronteiras, TLS por mock/código, honestidade, limites de saída/leitura e regressões. Não foram identificados achados VAL5 bloqueadores. Limitações já declaradas (sem validação de cadeia TLS, sem corpo/redirect, sem análise de segurança de conteúdo) permanecem documentadas e coerentes com o comportamento.
