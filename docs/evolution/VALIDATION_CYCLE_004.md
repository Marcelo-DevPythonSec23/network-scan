# Validação independente — Ciclo 004 (EVO-004)

**Incremento:** identificação de serviços TCP por banner passivo (`services`)
**Branch validada:** `evolution/cycle-004`
**Commit do incremento:** `0057625`
**Base do ciclo:** `evolution/cycle-003` em `e5d6d2f`
**Branch `main`:** `06e63aa` (confirmada intacta)
**Data:** 2026-12-01
**Ambiente:** Linux 7.0.0-44-generic, Python 3.12.3, `unittest`, rede usada apenas
em loopback (`127.0.0.1`) e TEST-NET-1 (`192.0.2.1`).

**Modo:** validação somente leitura. Nenhum código, teste ou README foi alterado.
A única escrita foi este relatório. Todos os resultados abaixo foram executados
neste ciclo de validação, sem confiar no `FIX_REPORT`/`CYCLE_004.md`.

---

## 1. Resultado por área

| # | Área | Status | Evidência principal |
|---|---|---|---|
| 1 | Git e escopo do diff | PASSED | `git branch -v`, `git log`, `git diff e5d6d2f..0057625 --stat/--name-only` |
| 2 | Suíte de testes | PASSED | `unittest discover` = 233 OK; `tests.test_services` = 27 OK |
| 3 | Funcional em loopback | PASSED | SSH/SMTP/desconhecido/silencioso/recusado/timeout reais |
| 4 | Fronteiras e validação CLI | PASSED | `--help`, portas/timeout/concorrência/target inválidos, dedupe |
| 5 | Segurança de saída | PASSED | ESC e 0x0b escapados; sem ESC real; limites 4096/120 confirmados |
| 6 | Regressões | PASSED | scan TCP/UDP, `discover`, `profiles list`, suíte completa |
| 7 | Documentação (README/CYCLE_004) | PARTIALLY_PASSED | Divergências P3 em `-v` e na semântica do preview |
| 8 | Honestidade da evidência | PASSED | Porta não é prova; `unidentified` não carrega serviço/confiança |

**Veredito geral: PASSED**, com 4 achados residuais P3 (documentação/precisão de
mensagem), nenhum P0/P1/P2 e nenhuma regressão funcional.

---

## 2. Detalhamento

### 2.1 Git e escopo — PASSED

```
$ git branch -v
  ...
* evolution/cycle-004 0057625 feat(services): identify TCP services from passive banners [EVO-004]
  evolution/cycle-003 e5d6d2f ...
  main                06e63aa ...

$ git log --oneline -3
0057625 feat(services): identify TCP services from passive banners [EVO-004]
e5d6d2f refactor(profiles): share profile-name invariant across CLI and data layer [EVO-003 VAL3H-003]
3d74830 fix(profiles): harden validation, output escaping and profile seeding [EVO-003 SEC3-001/002/003]

$ git status --short
?? AGENTS.md
?? docs/

$ git diff e5d6d2f..0057625 --stat
 CLI/parser.py          |  62 ++++++++-
 README.md              |  80 +++++++++--
 fingerprint/service.py | 260 +++++++++++++++++++++++++++++++++++
 main.py                |  80 +++++++++++
 tests/test_services.py | 359 +++++++++++++++++++++++++++++++++++++++++++++++++
 5 files changed, 824 insertions(+), 17 deletions(-)

$ git diff e5d6d2f..0057625 --name-only
CLI/parser.py
README.md
fingerprint/service.py
main.py
tests/test_services.py

$ git rev-parse --short main
06e63aa
```

Confirmado:
- `docs/` e `AGENTS.md` estão **untracked** e **não** entram no commit/diff.
- `main` permanece em `06e63aa`.
- O diff toca apenas os 5 arquivos esperados, sem dependências novas.
- `fingerprint/service.py` e `tests/test_services.py` são adições; `CLI/parser.py`,
  `main.py` e `README.md` são modificações.

### 2.2 Suíte de testes — PASSED

```
$ python3 -m unittest discover -s tests
Ran 233 tests in 4.779s
OK

$ python3 -m unittest -v tests.test_services
Ran 27 tests in 0.149s
OK
```

Os 27 testes de `tests/test_services.py` foram todos executados e aprovados
(parser, classificação, modelo, loopback real e fluxo CLI).

Contagem de definições `def test_` por `git show`:
- `e5d6d2f` (base): 207 definições
- `0057625` (head): 234 definições
- Delta: **+27**, exatamente o arquivo novo `tests/test_services.py`.
- `unittest` executa 233 no head; a diferença de 1 definição não coletada já
  existe na base (pré-existente, não introduzida por este ciclo).

`git diff e5d6d2f..0057625 --name-status -- tests/` → `A tests/test_services.py`.
Nenhum teste existente foi removido, alterado ou afrouxado. A contagem de
baseline de 206 testes não foi re-executada porque a validação proíbe checkout;
a prova de não-regressão vem do diff de `tests/` (somente adição) e da suíte
completa em 233 OK.

### 2.3 Funcional em loopback — PASSED

Servidores temporários em `127.0.0.1` (porta efêmera) enviando banners reais.
Comando: `python3 main.py services 127.0.0.1 --ports <5 portas> --timeout 1`.

Saída real (ordem de submissão preservada: SSH, SMTP, desconhecido, silencioso, recusado):

```
TCP/32935: ssh (high confidence) (127.0.0.1) - SSH identification string; observed: SSH-2.0-OpenSSH_VAL4
TCP/36647: smtp (medium confidence) (127.0.0.1) - SMTP greeting; observed: 220 mail.val4 ESMTP Postfix
TCP/46107: unidentified (127.0.0.1) - unrecognized banner: HELLO unknown service
TCP/36919: unidentified (127.0.0.1) - no banner within 1s
TCP/54311: unreachable (127.0.0.1) - connection refused (RST)
--- stderr ---
2 service(s) identified out of 5 probed
```

`-v` com SSH real:

```
TCP/36117: ssh (high confidence) (127.0.0.1) - SSH identification string; observed: SSH-2.0-OpenSSH_VAL4
  limitation: passive banner only: no application request was sent
  limitation: a missing or unrecognized banner does not prove the port is unused
--- stderr ---
1 service(s) identified out of 1 probed
```

Timeout de conexão real (TEST-NET-1, permitido):

```
$ python3 main.py services 192.0.2.1 --ports 9 --timeout 1
TCP/9: unreachable (192.0.2.1) - no connection within 1s
0 service(s) identified out of 1 probed
exit=0
```

| Cenário | Estado observado | Serviço/confiança | Evidência |
|---|---|---|---|
| `SSH-2.0-OpenSSH_VAL4` | `identified` | `ssh` / `high` | banner SSH |
| `220 ... ESMTP` | `identified` | `smtp` / `medium` | saudação SMTP |
| `HELLO unknown service` | `unidentified` | — | banner não reconhecido |
| peer silencioso (aceita, não envia) | `unidentified` | — | `no banner within 1s` |
| porta fechada (RST) | `unreachable` | — | `connection refused (RST)` |
| conexão sem resposta | `unreachable` | — | `no connection within 1s` |

Ordem determinística: a saída seguiu exatamente a ordem das portas fornecidas,
apesar de concorrência. Resumo `N service(s) identified out of M probed` em
stderr confirmado.

### 2.4 Fronteiras e validação CLI — PASSED

| Comando | Exit | Resultado real |
|---|---|---|
| `services --help` | 0 | Mostra `target`, `--ports`, `--timeout`, `--concurrency`, `-v` |
| `--ports 0` | 2 | `port must be between 1 and 65535` |
| `--ports 65536` | 2 | `port must be between 1 and 65535` |
| `--ports ""` | 2 | `ports must be a comma-separated list of port numbers` |
| `--ports` com 33 itens | 2 | `accepts at most 32 ports` |
| `--timeout 31` | 2 | `timeout must be at most 30 seconds` |
| `--timeout 30` | 0 | Aceito; `0 service(s) identified out of 3 probed` |
| `--concurrency 129` | 2 | `concurrency must be between 1 and 128` |
| target `::1` | 2 | `URLs and IPv6 are not accepted` |
| target `http://example.com` | 2 | `URLs and IPv6 are not accepted` |
| `--ports 80,443,80` | 0 | `0 service(s) identified out of 2 probed` (deduplicado) |

Defaults confirmados: `--timeout 30` sem `--ports` gerou `out of 3 probed`
(22, 80, 443), coerente com `DEFAULT_SERVICE_PORTS`.

### 2.5 Segurança de saída — PASSED

Banner hostil `EVIL\x1b[31mBANNER\x0aSECOND-LINE\r\n`:

```
exit: 0
raw ESC present: False
escaped \x1b present: True
raw newline byte count: 1   (apenas o \n da própria linha de saída)
repr: b'TCP/41155: unidentified (127.0.0.1) - unrecognized banner: EVIL\\x1b[31mBANNER\n'
```

Banner com control char `0x0b` (`CTRL\x0bVERT`):

```
repr: 'TCP/32819: unidentified (127.0.0.1) - unrecognized banner: CTRL\\x0bVERT\n'
escaped \x0b: True | raw 0x0b: False
```

Limites:

```
MAX_BANNER_BYTES: 4096  MAX_BANNER_PREVIEW: 120
grab_banner read len: 4096          # banner de 4596 bytes lido até o teto
max consecutive Z: 120              # preview truncado em 120 + "..."
has '...' suffix: True
```

Conclusão: não há ESC real nem caractere de controle bruto na saída; ESC e 0x0b
são escapados (`\x1b`, `\x0b`). Observação P3: um `\n` no banner **não** vira
`\x0a` — `_preview` corta na primeira linha (`service.py:143-149`), então o
conteúdo após o newline é descartado. A propriedade de segurança (sem injeção de
linha/escape) foi cumprida; apenas a forma "escapar como `\x0a`" não ocorre.

### 2.6 Regressões — PASSED

```
$ python3 main.py 127.0.0.1 -p 9 --timeout 1
exit=0  -> TCP/9: closed (127.0.0.1)

$ python3 main.py 127.0.0.1 -m udp -p 9 --timeout 1
exit=0  -> UDP/9: closed (127.0.0.1)

$ python3 main.py discover 127.0.0.1 --ports 9 --timeout 1
exit=0  -> 127.0.0.1 up (TCP/9 closed (RST)); 1 host(s) up out of 1 scanned

$ NETWORK_SCANNER_DB_PATH=/tmp/opencode/val4.db python3 main.py profiles list
exit=0  -> default: 10 tcp, 10 udp / mail: 7 tcp, 0 udp / web: 4 tcp, 1 udp

$ python3 -m unittest discover -s tests
Ran 233 tests in 4.813s
OK
```

Nenhuma regressão observada em scan TCP, scan UDP, `discover` ou `profiles`.

### 2.7 Documentação — PARTIALLY_PASSED

Conferido contra o código:
- README "Estado atual", seção "Identificação de serviços", arquitetura, fluxo,
  limitações, testes e roadmap: coerentes com o comportamento observado.
- `CYCLE_004.md`: objetivos, decisões, contagem de 233 testes, estados,
  confiança e limites conferem com o código/testes reais.

Divergências encontradas (todas P3, não funcionais):
1. `-v` / `--verbose` está descrito como "também mostrar evidência e limitações"
   (`CLI/parser.py` help e README, tabela da seção de serviços), mas a evidência
   é **sempre** impressa; `-v` acrescenta apenas as linhas `limitation:`. A frase
   da linha 242 do README ("também mostra as limitações") está correta.
2. O preview do banner é a **primeira linha**, limitado a 120 caracteres +
   `...`, mas isso não está documentado no README nem no `CYCLE_004.md`; a
   consequência é que um `\n` no banner é truncado em vez de escapado.
3. `ServiceConfidence` aceita `"low"` (`fingerprint/service.py:22,114`), mas
   nenhuma regra o produz e a documentação declara apenas `high`/`medium`.

### 2.8 Honestidade da evidência — PASSED

- **Número de porta não é prova:** `_classify(banner)` não consulta porta nem a
  base IANA (`fingerprint/service.py:152-161`); `_run_services` apenas usa a
  porta para conectar. Evidência executada: SSH foi identificado como `ssh`
  em porta efêmera aleatória (ex.: 32935/36117), não na 22; banner desconhecido
  na mesma faixa permaneceu `unidentified`.
- **`unidentified` não é lido como "serviço ausente":** o modelo rejeita
  serviço/confiança em estado não identificado (`service.py:127-140`) e toda
  saída inclui a limitação "a missing or unrecognized banner does not prove the
  port is unused". Testes de modelo cobrem isso.
- **Confiança como hipótese:** saída usa `(high|medium confidence)` e a
  documentação afirma explicitamente que um banner reconhecido é hipótese, não
  certeza (README "Interpretação e limitações"; CYCLE §2/§6).
- Observação P3: peer que fecha imediatamente sem enviar banner é rotulado
  `no banner within 1s`, embora não tenha havido timeout. O estado
  `unidentified` continua correto, mas o texto sugere uma causa de tempo.

---

## 3. Achados residuais

| ID | Severidade | Confiança | Descrição | Arquivo(s) |
|---|---|---|---|---|
| VAL4-001 | P3 | Alta | Help de `-v` e tabela do README dizem que `-v` mostra "evidência e limitações"; a evidência é sempre mostrada e `-v` só adiciona limitações. | `CLI/parser.py` (help de `services`), `README.md:254` |
| VAL4-002 | P3 | Alta | Preview do banner é primeira linha + 120 chars + `...`; não documentado. `\n` no banner é truncado (não vira `\x0a`), embora a saída continue segura. | `fingerprint/service.py:143-149`, `README.md`, `CYCLE_004.md` |
| VAL4-003 | P3 | Alta | Banner vazio por fechamento imediato do peer é reportado como `no banner within Xs`, sugerindo timeout. Estado `unidentified` permanece honesto. | `fingerprint/service.py:230-237` |
| VAL4-004 | P3 | Alta | Modelo aceita confiança `low`, mas nenhuma regra a emite; documentação fala só em `high`/`medium`. Inconsistência de contrato latente. | `fingerprint/service.py:22,114` |

Nenhum achado P0/P1/P2. Nenhuma correção incompleta de causa raiz foi
identificada nas áreas funcionais, de segurança ou de regressão.

---

## 4. Testes executados (resumo)

| Comando | Resultado |
|---|---|
| `python3 -m unittest discover -s tests` | 233 testes, OK (executado 2x) |
| `python3 -m unittest -v tests.test_services` | 27 testes, OK |
| Harness loopback multi-porta (SSH/SMTP/desconhecido/silencioso/recusado) | OK, estados e resumo corretos |
| `services ... -v` (SSH real) | OK, limitações exibidas |
| Banner hostil ESC/0x0a/0x0b e banner longo | OK, sem ESC/controle bruto; 4096/120 confirmados |
| `services 192.0.2.1:9 --timeout 1` (TEST-NET-1) | `unreachable`, `no connection within 1s` |
| Fronteiras CLI (portas 0/65536/vazio/33; timeout 31/30; concurrency 129; IPv6/URL; dedupe) | Todos os exits esperados (2/2/2/2/2/0/2/2/2/0) |
| `main.py 127.0.0.1 -p 9 --timeout 1` | exit 0 |
| `main.py 127.0.0.1 -m udp -p 9 --timeout 1` | exit 0 |
| `main.py discover 127.0.0.1 --ports 9 --timeout 1` | exit 0 |
| `NETWORK_SCANNER_DB_PATH=... profiles list` | exit 0 |

Testes não executados e motivo:
- Re-execução da suíte em `e5d6d2f` para confirmar o baseline de 206: exigiria
  checkout/worktree, proibido nesta validação. Mitigação: diff de `tests/` mostra
  apenas adição e a suíte completa no head passa com 233.

---

## 5. Conclusão

O incremento EVO-004 está **funcionalmente correto, seguro para impressão de
dados não confiáveis e sem regressões observáveis**. A causa raiz das
funcionalidades declaradas (novo comando `services`, modelo de evidência,
classificação por banner passivo, validação de limites, escape e resumo em
stderr) foi verificada por execução real, não apenas por leitura de relatório.

As únicas ressalvas são **P3 de documentação/precisão de mensagem** (VAL4-001 a
VAL4-004), que não bloqueiam a aceitação: `-v`, semântica do preview/`\n`,
rótulo de peer que fecha imediatamente e o nível `low` aceito mas nunca emitido.
Recomenda-se corrigi-las em um ajuste documental incremental.

**Recomendação:** aceitar o incremento com as ressalvas P3 registradas; nenhuma
intervenção humana é necessária para os critérios funcionais, de segurança ou de
regressão.
