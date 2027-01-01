# Validação independente — Ciclo 006 (saída estruturada JSON/CSV)

**Validador:** QA Validator (subagente independente)
**Data:** 2026-12-01
**Projeto:** `/home/marcelo/projetos/scan`
**Branch validada:** `evolution/cycle-006` @ `ddba1b1`
**Base:** `evolution/cycle-005` @ `cd93748`
**`main`:** `06e63aa` (intacta)
**Ambiente:** Linux, Python 3.12.3, `unittest`, loopback `127.0.0.1` e TEST-NET `192.0.2.0/30`

Todas as saídas abaixo foram produzidas nesta validação. Nada foi alterado em
código, testes ou README; a única escrita no projeto é este relatório.

## 1. Resumo por área

| # | Área / critério | Estado | Evidência |
|---|---|---|---|
| 1 | Git: branch, log, diff e escopo do commit | PASSED | `git branch -vv`, `git log`, `git status`, `git diff --name-status` |
| 2 | Suíte completa e testes de saída; nenhum teste removido | PASSED | `Ran 300 tests ... OK`; `Ran 30 tests ... OK`; diff de `tests/` só adiciona `test_output.py` |
| 3 | JSON de `scan` (parse, tipos, stderr) | PASSED | `json.load` + `json.tool`; `port=9:int`, `reason=None`, `detail=None` |
| 4 | CSV de `scan` (cabeçalho, null→vazio, stdout limpo) | PASSED | arquivo CSV começa no cabeçalho; `reason`/`detail` vazios |
| 5 | JSON/CSV de `discover` e inclusão de `unresponsive` | PASSED | array com 2 hosts `unresponsive`; texto só com `-v` |
| 6 | `services` e `http` estruturados | PASSED | CSV/JSON reais; `status_code=200:int`; resumos em stderr |
| 7 | Fronteiras de `--format` | PASSED | três cenários com `exit=2` e mensagem específica |
| 8 | Determinismo de ordem IP/porta | PASSED | duas execuções idênticas; ordem `[22,53,...,8080,8443]` (ver VAL6-001) |
| 9 | Segurança de dados (fórmula CSV, JSON, controle em texto) | PASSED | escape `'=cmd`; JSON `"=cmd"`; texto `\x09`/`\x1b` (ver VAL6-005) |
| 10 | Regressões (TCP/UDP, discover, services, profiles, suíte) | PASSED | saídas reais + 300 testes |
| 11 | Documentação vs. código | PARTIALLY_PASSED | README/CYCLE coerentes no geral; 2 divergências P3 (VAL6-002/003) |

**Contagem:** 10 PASSED, 1 PARTIALLY_PASSED, 0 FAILED, 0 NEEDS_HUMAN_REVIEW.
**Veredito geral:** **PARTIALLY_PASSED** — nenhum defeito funcional P0/P1/P2;
apenas achados P3 de documentação/casos de borda.

## 2. Detalhamento

### 2.1 Git e escopo do commit — PASSED

```
$ git branch -vv
* evolution/cycle-006 ddba1b1 feat(output): add JSON and CSV result formats [EVO-006]
  evolution/cycle-005 cd93748 ...
  main                06e63aa [origin/main] ...

$ git status --porcelain=v1 -uall
?? AGENTS.md
?? docs/audit/...
?? docs/evolution/CYCLE_006.md
... (docs/ e AGENTS.md permanecem untracked)

$ git rev-parse main
06e63aa66cdbe8968de9527ddbe1b40497769ca9

$ git diff --stat cd93748..ddba1b1
 CLI/output.py        | 149 +++++++++++++++++
 CLI/parser.py        |  19 +++
 README.md            |  89 +++++++---
 main.py              |  46 ++++-
 tests/test_output.py | 462 +++++++++++++++++++++++++++++++++++++++++++++++++++
 5 files changed, 744 insertions(+), 21 deletions(-)

$ git diff --name-status cd93748..ddba1b1
A CLI/output.py
M CLI/parser.py
M README.md
M main.py
A tests/test_output.py
```

Confere: base `cd93748`, incremento `ddba1b1`, `main` em `06e63aa`, e
`docs/`/`AGENTS.md` fora do commit.

### 2.2 Suíte e testes de saída — PASSED

```
$ python3 -m unittest discover -s tests
Ran 300 tests in 6.385s
OK

$ python3 -m unittest -v tests.test_output
Ran 30 tests in 0.099s
OK   (30/30 ok)

$ git diff --name-status cd93748..ddba1b1 -- tests/
A tests/test_output.py
$ git diff cd93748..ddba1b1 -- tests/ | grep -E '^-[^-]'
(nenhuma linha)
```

Os 30 testes declarados existem e passam. Nenhum teste preexistente foi
removido ou alterado (o diff de `tests/` é apenas adição de `test_output.py`).

### 2.3 JSON de `scan` — PASSED

```
$ python3 main.py 127.0.0.1 -p 9 --timeout 1 --format json
exit=0
stdout:
[
  {"host":"127.0.0.1","port":9,"protocol":"tcp","state":"closed",
   "reason":null,"detail":null,"target":"127.0.0.1"}
]
stderr: banner ASCII (NETWORK SCANNER) + "by: Cyber Mr. M"

$ python3 -c "import json; r=json.load(open('/tmp/.../scan.json'))[0]; ..."
list 1
{'host':'str','port':'int','protocol':'str','state':'str','reason':'NoneType',
 'detail':'NoneType','target':'str'}
reason None detail None port 9
```

`python3 -m json.tool` também parseou o arquivo. Banner e resumo não vazam para
stdout. Tipos nativos preservados (`port` número, `reason`/`detail` `null`).

### 2.4 CSV de `scan` — PASSED

```
$ python3 main.py 127.0.0.1 -p 9 --timeout 1 --format csv
exit=0
host,port,protocol,state,reason,detail,target
127.0.0.1,9,tcp,closed,,,127.0.0.1
stderr: banner apenas (scan não imprime resumo)
```

Cabeçalho na primeira linha; `reason`/`detail` nulos viram células vazias; nenhum
banner em stdout.

### 2.5 `discover` estruturado — PASSED

```
$ python3 main.py discover 192.0.2.0/30 --ports 9 --timeout 1 --format json
exit=0
[
  {"host":"192.0.2.1","state":"unresponsive","port":null,
   "evidence":"no reachability signal from TCP ports 9; last observation: TCP/9 timeout"},
  {"host":"192.0.2.2","state":"unresponsive","port":null, ...}
]
stderr: banner + "0 host(s) up out of 2 scanned"

$ python3 main.py discover 192.0.2.0/30 --ports 9 --timeout 1        # sem -v
(sem linhas de host; só banner/summary)

$ python3 main.py discover 192.0.2.0/30 --ports 9 --timeout 1 -v
192.0.2.1 unresponsive (no reachability signal ...)
192.0.2.2 unresponsive (no reachability signal ...)
```

Array JSON válido; `unresponsive` incluído no documento estruturado e omitido no
texto sem `-v`, como documentado.

### 2.6 `services` e `http` estruturados — PASSED

`services` porta 9 (fechada):

```
$ python3 main.py services 127.0.0.1 --ports 9 --timeout 1 --format csv
host,port,protocol,state,service,confidence,evidence,limitations
127.0.0.1,9,tcp,unreachable,,,tcp_connect: connection refused (RST),passive banner only: ...

$ python3 main.py services 127.0.0.1 --ports 9 --timeout 1 --format json
[{"host":"127.0.0.1","port":9,...,"service":null,"confidence":null,
  "evidence":[{"method":"tcp_connect","observation":"connection refused (RST)"}],
  "limitations":[...]}]
stderr: banner + "0 service(s) identified out of 1 probed"
```

`http` contra `python3 -m http.server 18080 --bind 127.0.0.1`:

```
$ python3 main.py http 127.0.0.1 --scheme http --ports 18080 --timeout 2 --format json
"status_code": 200, "reason": "OK", "headers": [ {"name":"Server", ...} ],
"tls": null, "evidence": [...], "limitations": [...]
status_code 200 int  headers list  tls None
stderr: "1 HTTP response(s) observed out of 1 probed"

$ python3 main.py http 127.0.0.1 --scheme http --ports 18080 --timeout 2 --format csv
host,port,scheme,state,status_code,reason,headers,tls,evidence,limitations
127.0.0.1,18080,http,observed,200,OK,"Server: ...; Date: ...; Content-type: ...",,request: HEAD / HTTP/1.0; response: HTTP 200 OK,...
```

Status numérico no JSON, `tls` nulo vira célula vazia no CSV, resumo em stderr.

### 2.7 Fronteiras de `--format` — PASSED

```
$ python3 main.py 127.0.0.1 -p 9 --format xml
main.py: error: argument --format: invalid choice: 'xml' (choose from 'text', 'json', 'csv')
exit=2

$ python3 main.py 127.0.0.1 -p 9 --os-fingerprint --format json
main.py: error: --os-fingerprint is only available with --format text
exit=2

$ python3 main.py --update-knowledge --format csv
main.py: error: --format cannot be used with --update-knowledge
exit=2

$ python3 main.py 127.0.0.1 -p 9 --timeout 1 --format text
stdout: banner ASCII + "TCP/9: closed (127.0.0.1)"
exit=0
```

`--format text` mantém o comportamento anterior (banner + linha legível no
stdout). As três fronteiras retornam 2 e não tocam a rede/DB.

### 2.8 Determinismo — PASSED (com ressalva VAL6-001)

`scan` aceita somente uma porta por execução (`-p` é `type=int`; `9,18080`
retorna `exit=2`). Para validar ordem e estabilidade com múltiplas portas usei o
perfil `default` (10 portas) com um servidor real em `8080`:

```
$ python3 -m http.server 8080 --bind 127.0.0.1 &
$ python3 main.py 127.0.0.1 --profile default --timeout 2 --format json   # execução 1
n 10
order [22, 53, 80, 443, 445, 3306, 3389, 5432, 8080, 8443]
states [... (8080,'open'), demais 'closed']
$ python3 main.py ... --format json   # execução 2
$ diff det1.json det2.json
JSON identical
$ python3 main.py ... --format csv | cut -d, -f1-4
127.0.0.1,22,tcp,closed ... 127.0.0.1,8080,tcp,open ... 127.0.0.1,8443,tcp,closed
```

Ordem IP/porta determinística e igual ao perfil; JSON idêntico entre execuções.
Porta 9 isolada também validada (`[(9, 'closed')]`).

### 2.9 Segurança de dados (fórmula, JSON, controle) — PASSED

Servidor HTTP loopback malicioso (`/tmp/opencode/evo6/mock_http.py`) respondendo
`200 =cmd` e cabeçalhos `+1`, `-1`, `@x`, `X-Tab: a<TAB>=cmd`, `X-Ctrl: a<ESC>b`:

```
$ python3 main.py http 127.0.0.1 --scheme http --ports 18081 --timeout 2 --format csv
...,200,'=cmd,"Server: BaseHTTP...; Date: ...; +1: x; -1: y; @x: z; X-Tab: a<TAB>=cmd; X-Ctrl: a<ESC>b",,...

reason  "'=cmd"          # apóstrofo no início da célula
headers 'Server: ...; +1: x; -1: y; @x: z; X-Tab: a\t=cmd; X-Ctrl: a\x1bb'

$ python3 main.py ... --format json
reason '=cmd'            # valor original preservado
hdrnames ['Server','Date','+1','-1','@x','X-Tab','X-Ctrl']

$ python3 main.py ... --format text -v
  header: X-Tab: a\x09=cmd
  header: X-Ctrl: a\x1bb

$ _safe_cell:
'=cmd' -> "'=cmd"   '+1' -> "'+1"   '-1' -> "'-1"   '@x' -> "'@x"
'\tcell' -> "'\tcell"   '\rcell' -> "'\rcell"   'plain' -> 'plain'
' a=cmd' -> ' a=cmd'
```

Confere: prefixo `'` apenas quando a célula começa com `= + - @ TAB CR`; JSON
mantém o texto original; modo texto escapa caracteres de controle
(`\x09`, `\x1b`). Observação P3 em VAL6-005: o CSV mantém TAB/ESC crus no meio de
células compostas (o escape de fórmula só cobre o início).

### 2.10 Regressões — PASSED

```
$ python3 main.py 127.0.0.1 -m udp -p 9 --timeout 1
UDP/9: closed (127.0.0.1)            exit=0

$ python3 main.py discover 127.0.0.1 --ports 9 --timeout 1
127.0.0.1 up (TCP/9 closed (RST))

$ python3 main.py services 127.0.0.1 --ports 9 --timeout 1
TCP/9: unreachable (127.0.0.1) - connection refused (RST)

$ NETWORK_SCANNER_DB_PATH=/tmp/opencode/evo6/test.db python3 main.py profiles list
database: 5 tcp, 0 udp
default: 10 tcp, 10 udp
mail: 7 tcp, 0 udp
web: 4 tcp, 1 udp
exit=0; DB temporário criado (28672 bytes)
```

Suíte completa já executada: 300 testes OK. Nenhuma regressão funcional
observada nos comandos textuais.

### 2.11 Documentação — PARTIALLY_PASSED

Verificado contra o código:

- `CYCLE_006.md`: 30 testes (confirmado), banner em stderr no estruturado
  (confirmado), JSON nativo e CSV achatado (confirmado), `discover` com
  `unresponsive` (confirmado), `--os-fingerprint`/`--update-knowledge`
  text-only (confirmado).
- README: seção "Saída estruturada", arquitetura, fluxo de dados, limitações,
  testes e roadmap estão coerentes com o comportamento observado, **exceto**:
  - **VAL6-002:** README linha 452 descreve `CLI/output.py` como
    "serialização de resultados em text/json/csv", mas o módulo só implementa
    JSON/CSV; `render_rows` levanta `ValueError` para `text` e o texto é
    renderizado em `main.py`.
  - **VAL6-003:** a tabela "Argumentos disponíveis" (linhas 65–74) omite
    `--format` para `scan`; a opção só aparece na seção posterior.

## 3. Testes executados

| Comando | Resultado |
|---|---|
| `python3 -m unittest discover -s tests` | 300 testes, OK (6.385s) |
| `python3 -m unittest -v tests.test_output` | 30 testes, OK (0.099s) |
| `git diff cd93748..ddba1b1 -- tests/` | só adição de `tests/test_output.py`; 0 remoções |
| `main.py 127.0.0.1 -p 9 --format json` | parse OK; tipos nativos; banner stderr |
| `main.py 127.0.0.1 -p 9 --format csv` | cabeçalho + linha; null vazio; stdout limpo |
| `main.py discover 192.0.2.0/30 --format json` | array, 2 `unresponsive` |
| `main.py services 127.0.0.1 --ports 9 --format csv/json` | estados/evidências corretos |
| `main.py http 127.0.0.1 --ports 18080 --format json/csv` | `status_code` int; TLS null; resumo stderr |
| três fronteiras `--format` inválidas | exit=2, mensagens corretas |
| `--profile default` JSON duas vezes | idênticos; ordem estável |
| mock HTTP com fórmulas/controle | CSV `'=cmd`, JSON `=cmd`, texto `\x09`/`\x1b` |
| `scan -m udp`, `discover`, `services`, `profiles list` | sem regressão |
| `NETWORK_SCANNER_DB_PATH=... profiles list` | DB temporário, 4 perfis |

Nenhum teste de rede externa foi executado; apenas loopback e TEST-NET.

## 4. Achados

| ID | Severidade | Confiança | Descrição |
|---|---|---|---|
| VAL6-001 | P3 | Alta | `scan` só aceita uma porta por execução (`-p` é inteiro único); não é possível escanear 9 e a porta local em um único `--format`. Determinismo validado via `--profile default`. O README documenta `-p` singular, então é limitação de expectativa, não defeito de código. |
| VAL6-002 | P3 | Alta | README linha 452 atribui a `CLI/output.py` a serialização `text/json/csv`, mas `render_rows` só cobre JSON/CSV e levanta `ValueError` para `text`; texto continua em `main.py`. |
| VAL6-003 | P3 | Alta | README omite `--format` na tabela de argumentos do `scan` (linhas 65–74), embora a opção exista e esteja descrita depois. |
| VAL6-004 | P3 | Média | Inspeção: nos caminhos de erro `EMFILE/ENFILE`, `discover`/`services`/`http` retornam antes de `render_rows` (`main.py` ~197–200, ~271–274, ~383–386), então em modo estruturado não emitem o documento JSON/CSV mesmo com linhas já coletadas. Não reproduzido por exigir esgotamento de descritores; recomenda-se teste dedicado. |
| VAL6-005 | P3 | Alta | CSV mantém TAB/ESC crus no interior de células compostas (ex.: valor de cabeçalho HTTP). O escape de fórmula só trata o primeiro caractere; o modo texto escapa controles, o CSV não. JSON escapa controles conforme a especificação. Risco baixo para consumidores que imprimem CSV cru no terminal. |

Nenhum achado P0/P1/P2. Não foram identificadas regressões nos comandos
existentes.

## 5. Correções incompletas / pendências

- Nenhuma correção funcional incompleta no escopo do incremento.
- Documentação: ajustar VAL6-002 e VAL6-003 (P3, cosmético).
- Opcional: tratar o caminho de erro estruturado (VAL6-004) e decidir política
  para caracteres de controle no CSV (VAL6-005).

## 6. Conclusão

O incremento EVO-006 entrega o que foi declarado: `--format text|json|csv` em
`scan`, `discover`, `services` e `http`, JSON com tipos nativos, CSV achatado com
escape de fórmula, banner/resumo em stderr no modo estruturado, testes (300 no
total, 30 novos) e nenhuma regressão observada. As fronteiras de formato e a
segurança de dados foram reproduzidas com saída real.

O veredito fica **PARTIALLY_PASSED** apenas por divergências P3 de documentação
e por um caminho de erro estruturado não coberto por teste; não há bloqueio
funcional. Intervenção humana é de baixa urgência (correções de README e,
opcionalmente, cobertura do caminho `EMFILE/ENFILE`).
