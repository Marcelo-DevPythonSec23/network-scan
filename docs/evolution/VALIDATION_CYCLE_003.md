# VALIDATION_CYCLE_003 — Validação Independente do Incremento EVO-003

**Papel:** QA Validator independente (somente leitura em código, testes, README e
CYCLE_003.md). Nenhuma correção foi aplicada por esta validação.
**Branch validada:** `evolution/cycle-003`, HEAD `76b2f45`.
**Incremento validado:** `76b2f454ca9b9d49d8e23b02c19a593855aa6e6`
(`feat(profiles): add local profile and port-record administration [EVO-003]`).
**Base:** `evolution/cycle-002` em `cff3b46`.
**`main`:** `06e63aa66cdbe8968de9527ddbe1b40497769ca9` — intacta (nenhum commit
deste ciclo a alcança; `git branch --contains 76b2f45` devolve apenas
`evolution/cycle-003`).
**Data/hora da validação:** 2026-12-01T20:30Z (executada integralmente por este
agente).
**Ambiente:** Linux, Python 3.12.3, repositório em `/home/marcelo/projetos/scan`.
**Única escrita produzida por esta validação:** este arquivo
(`docs/evolution/VALIDATION_CYCLE_003.md`). Temporários em
`/tmp/opencode/qaval3/` foram criados, usados e **removidos ao final**.
**Nenhum código, teste ou README de produção foi alterado.**
Evidência: `git status --porcelain --untracked-files=no` -> vazio, antes e depois.

> Nota de atribuição: `docs/evolution/SECURITY_REVIEW_CYCLE_003.md` (conteúdo
> `placeholder`, 12 bytes, mtime 2026-12-01 17:38) apareceu durante esta sessão
> e **não** foi criado por este validador — presumivelmente outro agente em
> paralelo. A única escrita desta validação é `VALIDATION_CYCLE_003.md`.

---

## 1. Estado do repositório (verificado, não declarado)

```
$ git branch -v
  audit/fix-cycle-001 229c111 fix(knowledge): reject symlinked and percent-encoded database override paths [AUDIT-001 ciclo 3]
  evolution/cycle-002 cff3b46 fix(discovery): cap hostname expansion and timeout, report EMFILE summary [EVO-002 REV-001/003/004 SEC2-001]
* evolution/cycle-003 76b2f45 feat(profiles): add local profile and port-record administration [EVO-003]
  main                06e63aa feat: Network Scanner CLI with TCP/UDP discovery, raw communication sessions and complete test suite

$ git log --oneline -3
76b2f45 feat(profiles): add local profile and port-record administration [EVO-003]
cff3b46 fix(discovery): cap hostname expansion and timeout, report EMFILE summary [EVO-002 REV-001/003/004 SEC2-001]
258a63c feat(discovery): add TCP-based IPv4 host discovery [EVO-002]

$ git status --short
?? AGENTS.md
?? docs/

$ git status --porcelain --untracked-files=no
(saída vazia)
```

**Confirmações:**
- O incremento toca **apenas 6 arquivos versionados**; `docs/` e `AGENTS.md`
  permanecem untracked, fora do commit (conforme alegado).
- `main` intacta: `git merge-base --is-ancestor cff3b46 main` -> falso;
  `git branch --contains 76b2f45` -> apenas `evolution/cycle-003`.
- Data do commit: `2026-12-01 17:24:06 -0300`.

```
$ git diff cff3b46..76b2f45 --stat
 CLI/parser.py           |  70 ++++++++++-
 README.md               |  82 ++++++++++--
 knowledge/database.py   |  94 ++++++++++----
 knowledge/repository.py |  83 ++++++++++++
 main.py                 | 128 +++++++++++++++++++++-
 tests/test_profiles.py  | 328 ++++++++++++++++++++++++++++++++++++++++++++++++++
 6 files changed, 743 insertions(+), 42 deletions(-)
```

Escopo revisado linha a linha: parser (subcomandos `profiles`/`knowledge` +
validação `_profile_name`), `knowledge/database.py` (`_validate_profile_data`,
`_load_builtin_profiles`, `builtin_profile_names`, semeadura por perfil),
`knowledge/repository.py` (5 mutações + `ProfileNotFoundError`), `main.py`
(`_run_profiles`, `_run_knowledge`, `_print_unknown_profile`, despacho),
README e testes. Nenhum arquivo fora do escopo declarado; nenhuma mudança de
política de `NETWORK_SCANNER_DB_PATH`, nenhuma dependência nova, nenhum
`subprocess`/`eval`/socket novo.

---

## 2. Tabela-resumo por área

| # | Área | Estado | Evidência (comando/saída) | Observações |
|---|---|---|---|---|
| A | Escopo do commit / integridade do Git | **PASSED** | `git diff --stat`, `git status`, `git branch -v` | 6 arquivos; `docs/`+`AGENTS.md` untracked; `main` intacta |
| B | Suíte completa de regressão | **PASSED** | `python3 -m unittest discover -s tests` -> `Ran 202 tests ... OK` | Contagem real: **202** (201 `ok` + 1 com print inline de SIGINT) |
| C | Testes do incremento | **PASSED** | `python3 -m unittest -v tests.test_profiles` -> `Ran 21 tests ... OK` | 21 testes, verídicos e comportamentais |
| D | Nenhum teste pré-existente removido/afrouxado | **PASSED** | `git diff cff3b46..76b2f45 -- tests/` -> só `test_profiles.py` novo | Base 202-21 = **181** testes, igual ao declarado; nenhum arquivo alterado |
| E | CLI `profiles` (list/show/create/add/remove/delete) | **PASSED** | saídas reais abaixo | Fluxo completo e persistente entre processos |
| F | Persistência de edições (não-ressurreição) | **PASSED** | `remove web tcp 443` + `add web tcp 9443` -> reaberto: `80, 8080, 8443, 9443` / `udp: 443` | 443 não voltou; 9443 permaneceu |
| G | Códigos de saída (0/1/2) | **PASSED** | todos os casos exigidos verificados | Conforme o contrato declarado |
| H | Validação de entradas inválidas | **PASSED** | `""`, `-x`, `a b`, 65 chars, `sctp`, `0`, `65536` -> exit 2 | argparse + repositório |
| I | `knowledge lookup` | **PASSED** | vazio -> `no local records for 443/tcp`, exit 0; com `PortEntry` -> `443/tcp:` + `https - ...` | offline, sem rede |
| J | Integridade SQLite / cascade | **PASSED** | `profile_ports` de perfil excluído = 0 linha | `ON DELETE CASCADE` ativo |
| K | Regressões funcionais (scan/discover/udp/update) | **PASSED** | `TCP/9: closed`, `UDP/9: closed`, `discover` exit 0, `--update-knowledge` falho -> exit 2 | Sem rastro; scan honra perfil editado |
| L | Documentação (README + CYCLE_003) | **PARTIALLY_PASSED** | leitura cruzada com o código | Divergência factual menor — VAL3-001 |
| M | Achados residuais | **PASSED** (nenhum bloqueador) | VAL3-001..VAL3-005, todos P3 | Nenhum P0/P1/P2 |

**Contagem por estado das áreas:** PASSED 12 · PARTIALLY_PASSED 1 · FAILED 0 · NEEDS_HUMAN_REVIEW 0.

---

## 3. Detalhamento por verificação

### 3.1 Comandos `profiles` — comportamento real

Banco temporário `/tmp/opencode/qaval3/clean.sqlite3`
(`NETWORK_SCANNER_DB_PATH`), sempre removido ao final. O banner vai para
**stderr** (`show_banner(stream=sys.stderr if command else None)`), portanto o
stdout é limpo; as linhas abaixo já excluem o banner.

```
$ python3 main.py profiles --help          -> exit 0
usage: main.py profiles [-h] {list,show,create,delete,add,remove} ...
List, inspect and edit the local port profiles stored in SQLite. Built-in
profiles can be edited but not deleted.

$ python3 main.py profiles show web        -> exit 0
profile: web
tcp: 80, 443, 8080, 8443
udp: 443

$ python3 main.py profiles list            -> exit 0
database: 5 tcp, 0 udp
default: 10 tcp, 10 udp
mail: 7 tcp, 0 udp
web: 4 tcp, 1 udp
```

Round-trip completo em comandos separados (persistência entre processos):

```
$ python3 main.py profiles create lab          -> "profile 'lab' created"                exit 0
$ python3 main.py profiles add lab tcp 9000    -> "port 9000/tcp added to profile 'lab'" exit 0
$ python3 main.py profiles show lab            -> "tcp: 9000 / udp: (none)"              exit 0
$ python3 main.py profiles remove lab tcp 9000 -> "port 9000/tcp removed ..."            exit 0
$ python3 main.py profiles show lab            -> "tcp: (none) / udp: (none)"            exit 0
$ python3 main.py profiles delete lab          -> "profile 'lab' deleted"                exit 0
```

Códigos de saída (todos exigidos pelo escopo, todos confirmados):

| Comando | Saída | Exit | Esperado | OK |
|---|---|---|---|---|
| `profiles delete web` | `error: built-in profile 'web' cannot be deleted` | 2 | 2 | sim |
| `profiles create web` | `error: profile 'web' already exists` | 1 | 1 | sim |
| `profiles add web tcp 9443` (2ª vez) | `error: port 9443/tcp already present in profile 'web'` | 1 | 1 | sim |
| `profiles remove web udp 777` | `error: port 777/udp is not present in profile 'web'` | 1 | 1 | sim |
| `profiles show nope` | `error: unknown profile 'nope'` | 2 | 2 | sim |
| `profiles create ""` | `error: argument name: profile name must start and end ...` | 2 | 2 | sim |
| `profiles create -x` | `error: the following arguments are required: name` | 2 | 2 | sim |
| `profiles create "a b"` | validação de nome | 2 | 2 | sim |
| `profiles create "aaa…a"` (65 chars) | validação de nome | 2 | 2 | sim |
| `profiles add web sctp 80` | `invalid choice: 'sctp'` | 2 | 2 | sim |
| `profiles add web tcp 0` | `port must be an integer in the range 1..65535` | 2 | 2 | sim |
| `profiles add web tcp 65536` | idem | 2 | 2 | sim |

Observações de qualidade: as mensagens de erro vão para **stderr**, sem
traceback; o `argparse` devolve 2 para entrada inválida (configuração) e 1 para
conflito de estado — exatamente o contrato declarado em CYCLE_003 §2.5.

### 3.2 Persistência e não-ressurreição (causa raiz, não sintoma)

A correção de fato substituiu a semeadura "banco inteiro" (`INSERT OR IGNORE`
incondicional, que ressuscitava edições) por semeadura **por perfil**
(`SELECT 1 ... WHERE name = ?` -> `continue` se existir). Verificado
diretamente:

```
$ python3 main.py profiles remove web tcp 443   -> exit 0
$ python3 main.py profiles add web tcp 9443     -> exit 0
# fechou e reabriu em outro processo:
$ python3 main.py profiles show web
profile: web
tcp: 80, 8080, 8443, 9443      <- 443 NÃO voltou; 9443 permaneceu
udp: 443
```

Confirmação no arquivo SQLite, a partir de outro processo:

```
web rows: [('tcp', 80), ('tcp', 8080), ('tcp', 8443), ('tcp', 9443), ('udp', 443)]
```

Um cenário adicional, executado via API do repositório (o CLI bloqueia), mostra
**por que** a proteção de exclusão de embutidos é necessária e correta:

```
antes:   web tcp = (80, 8080, 8443, 9443)     # edição do usuário
delete_profile('web') + fechar + reabrir:
depois:  web tcp = (80, 443, 8080, 8443)      # 443 de fábrica voltou; 9443 perdida
```

Ou seja: a semeadura por perfil preserva edições enquanto o perfil existe, mas
**ressuscita a definição de fábrica completa** se o perfil desaparecer. A
proibição de exclusão de embutidos no CLI evita exatamente esse estado.
(Ver VAL3-001: a justificativa escrita em CYCLE_003 §2.1 está factualmente
errada.)

### 3.3 `knowledge lookup`

```
# banco sem dados IANA:
$ python3 main.py knowledge lookup 443 tcp
no local records for 443/tcp
exit=0                     # não é erro: a base simplesmente não foi atualizada

# com um PortEntry inserido via replace_iana_entries (2 linhas: 443/tcp e 443/udp):
$ python3 main.py knowledge lookup 443 tcp
443/tcp:
  https - http protocol over TLS/SSL
exit=0

$ python3 main.py knowledge lookup 443 udp
443/udp:
  https
exit=0

$ python3 main.py knowledge lookup 13999 tcp
no local records for 13999/tcp
exit=0
```

Nenhum acesso à rede ocorre: `get_port_knowledge` apenas faz `SELECT` em
`ports`. A saída não apresenta o registro como evidência de serviço ativo
(coerente com o §8.2 do AGENTS.md e com a limitação do README).

### 3.4 Integridade, permissões e caminhos de falha do banco

```
$ ls -l <db temporário>
-rw------- 1 marcelo marcelo 28672 ...   # 0600 preservado (os.open O_CREAT 0o600)

# cascade ao excluir perfil custom com portas:
$ python3 main.py profiles create cascade && add cascade tcp 9090 && add cascade udp 9091
tcp: 9090 / udp: 9091
$ python3 main.py profiles delete cascade   -> exit 0
profile_ports rows for cascade: 0
profile row:                   0

# falhas de banco sem traceback:
$ NETWORK_SCANNER_DB_PATH=/tmp/opencode/qaval3 python3 main.py profiles list
error: could not access local profile knowledge: [Errno 21] Is a directory: ...
exit=2
$ NETWORK_SCANNER_DB_PATH=<arquivo modo 0000> python3 main.py profiles list
error: could not access local profile knowledge: [Errno 13] Permission denied: ...
exit=2
```

`~/.network-scanner/knowledge.sqlite3` (banco real do usuário) **não foi
tocado**: mtime `out 1 16:03`, anterior a esta sessão (2026-12-01 17:24+).

### 3.5 Regressões funcionais

```
$ python3 main.py 127.0.0.1 -p 9 --timeout 1     -> TCP/9: closed (127.0.0.1)      exit 0
$ python3 main.py 127.0.0.1 --mode udp -p 9 --timeout 1 -> UDP/9: closed (127.0.0.1) exit 0
$ python3 main.py discover 127.0.0.1 --ports 9 --timeout 1
127.0.0.1 up (TCP/9 closed (RST))
1 host(s) up out of 1 scanned                                        exit 0
$ python3 main.py --update-knowledge  (com falha simulada de download)
ERROR: port knowledge update failed: simulated download failure
error: could not update local port knowledge: simulated download failure   exit 2
```

Scan honra o perfil **editado** (não a definição de fábrica):

```
$ python3 main.py profiles remove web tcp 80 && add web tcp 9443
$ python3 main.py profiles show web -> tcp: 443, 8080, 8443, 9443
$ python3 main.py 127.0.0.1 --profile web --timeout 1
TCP/443: closed / TCP/8080: closed / TCP/8443: closed / TCP/9443: closed   exit 0
# 80 não aparece -> o scan usa o conteúdo atual do banco, não profiles.json
```

Perfil inexistente e perfil sem portas continuam com erro claro:

```
$ python3 main.py 127.0.0.1 --profile ghost --timeout 1
error: unknown profile 'ghost'; available profiles: database, default, mail, web   exit 2
$ python3 main.py 127.0.0.1 --profile lab --timeout 1     # perfil recém-criado, vazio
error: profile 'lab' has no ports for tcp                                              exit 2
```

`python3 main.py --help` lista `profiles` e `knowledge` no epilog
("Commands: discover TARGET, profiles, knowledge, connect HOST PORT, ...").
`python3 -m compileall -q CLI discovery fingerprint knowledge network tests main.py` -> OK.

### 3.6 Testes

```
$ python3 -m unittest discover -s tests
Ran 202 tests in 4.575s

OK
$ python3 -m unittest -v tests.test_profiles
Ran 21 tests ... OK (21/21 ok)
```

Contagem real da suíte: **202 testes, 0 falhas, 0 erros, 0 skips**
(201 linhas `... ok` + 1 teste que imprime `SIGINT shutdown measured in 0.007s`
no lugar do sufixo `ok`).

Baseline: `git diff cff3b46..76b2f45 -- tests/` mostra **apenas** a adição de
`tests/test_profiles.py` (328 linhas); os outros 6 arquivos são byte-idênticos
a `cff3b46`. Portanto, 202 - 21 = **181 testes pré-existentes**, igual ao
baseline declarado em CYCLE_003 §4. Nenhum teste pré-existente foi removido,
renomeado, enfraquecido ou transformado em skip.

Qualidade dos 21 testes novos (lidos integralmente): cobrem parser (ações,
nomes/protocolo/porta inválidos), repositório (idempotência, edição de
embutidos, perfil ausente, valores inválidos, cascade), persistência real em
diretório temporário (reedição sobrevive à reabertura; semeadura não duplica) e
fluxo CLI ponta a ponta com `redirect_stdout/redirect_stderr` e
`NETWORK_SCANNER_DB_PATH` isolado. Nenhuma afirmação tautológica; todos usam
estado observável. Um teste cobre falha de banco sem traceback.

### 3.7 Documentação

| Item | Verificado | Resultado |
|---|---|---|
| README "Perfis e registros locais" | todos os comandos, sintaxes e saídas descritas existem e se comportam como documentado | OK |
| README "Perfis embutidos podem receber/perder portas, não podem ser excluídos" | confirmado em runtime | OK |
| README "Nomes ... letras, dígitos, `_`, `-`, até 64" | confere com `_profile_name` | OK |
| README "não mudam `knowledge/profiles.json`" | confere (banco é a cópia editável) | OK |
| README arquitetura (`repository.py` "consultas, edição de perfis...") | confere | OK |
| README fluxo de dados (`perfis:`/`consulta:`) | confere com o despacho real | OK |
| README Testes ("testes de administração cobrem ...") | confere com `tests/test_profiles.py` | OK |
| README Roadmap ("administração de perfis/registros locais concluída") | confere | OK |
| README limitações (sem renomear/import/JSON; case-sensitive; `profiles.json` não atualiza perfis existentes; `lookup` só local) | todas confirmadas em código | OK |
| CYCLE_003 §3 tabela de arquivos | confere com `git diff --name-only` | OK |
| CYCLE_003 §4 "202 testes, baseline 181" | confere (§3.6) | OK |
| CYCLE_003 §2.1 justificativa da proteção de exclusão | **divergente** | VAL3-001 |

Divergência única e não bloqueadora: VAL3-001 (ver §4).

---

## 4. Achados residuais (novos, ID VAL3-xxx)

Nenhum P0, P1 ou P2. Todos os achados são P3 (cosmético/documental/defensivo),
nenhum reprodutível como falha de usuário pelo CLI.

| ID | Título | Severidade | Confiança | Evidência |
|---|---|---|---|---|
| VAL3-001 | CYCLE_003 §2 (decisão 1) justifica a proteção de exclusão com razão factualmente errada: diz que, sem a proteção, o perfil "reaparece vazio"; na verdade ele reaparece **com a definição de fábrica completa** (e sobrescreve a edição do usuário) | P3 | Alta | §3.2: antes `(80, 8080, 8443, 9443)`; após `delete_profile('web')` + reabrir -> `(80, 443, 8080, 8443)` |
| VAL3-002 | `add_profile_port`/`remove_profile_port` mapeiam **qualquer** `sqlite3.IntegrityError` para "já presente"/"ausente", incluindo violação de FK quando o perfil não existe. A rota `ProfileNotFoundError` é inalcançável pelo CLI (há guarda `profile_exists` antes), e o sintoma seria uma mensagem enganosa | P3 | Alta | reprodução sintética com `profile_exists` forçado a `True`: `error: port 9000/tcp already present in profile 'ghost'`, exit 1 |
| VAL3-003 | `ProfileNotFoundError` (LookupError) não está no `except (OSError, sqlite3.Error, ValueError)` de `_run_profiles`; hoje inalcançável, mas qualquer caminho futuro que levante a exceção produziria traceback | P3 | Alta | leitura de `main.py` (`_run_profiles`) e da §3.2 |
| VAL3-004 | `profiles list` mantém o ramo `print("no local profiles")`, inalcançável: os 4 embutidos são sempre semeados e não podem ser excluídos pelo CLI | P3 | Alta | `profiles list` sempre lista >= 4 perfis |
| VAL3-005 | `_validate_profile_name` do repositório é mais frouxa que a do parser (aceita espaços internos e >64 chars); a validação completa depende do parser. Documentado como "duas camadas", mas uma chamada interna direta fica sem o limite de tamanho | P3 | Média | `knowledge/repository.py:14-19` vs `CLI/parser.py:116-127` |

**O que falta para fechar cada achado (não corrigido por este validador):**
- VAL3-001: corrigir o texto de CYCLE_003 §2.1 (e opcionalmente README) para
  descrever a ressurreição da definição de fábrica.
- VAL3-002/003: incluir `ProfileNotFoundError` no `except` de `_run_profiles` e
  inspecionar `exc.__cause__`/`sqlite3.IntegrityError` para distinguir PK de FK.
- VAL3-004: remover o ramo morto ou documentá-lo como defesa.
- VAL3-005: unificar a validação de nome entre parser e repositório.

Nenhum desses itens afeta o comportamento do incremento pelo CLI, a integridade
dos dados, os códigos de saída do contrato ou a regressão.

---

## 5. Regressões encontradas

**Nenhuma.** As frentes verificadas (scan TCP/UDP, `discover`,
`--update-knowledge`, `--profile`, `--help`, compileall) mantiveram o
comportamento da base `cff3b46`. Nenhum teste pré-existente falhou.

---

## 6. Conclusão geral

O incremento EVO-003 cumpre o que declara, com a **causa raiz** tratada: a
semeadura passou de "banco inteiro com `INSERT OR IGNORE`" para "por perfil,
condicional à existência", o que efetivamente impede que edições de perfis
embutidos sejam ressuscitadas — verificado em processos separados e no arquivo
SQLite. As mutações são transacionais, o cascade funciona, o banco permanece
`0600`, os caminhos de falha devolvem mensagens limpas com exit 2, e o scan
consome o perfil **editado**. A suíte real é de **202 testes OK** (21 novos,
181 pré-existentes intactos), dentro do declarado. Nenhuma regressão foi
encontrada e nenhum achado residual é P0-P2.

A documentação está essencialmente fiel ao código, com uma única divergência
factual (VAL3-001, P3, na justificativa do CYCLE_003).

**Veredito final: PASSED.**
Não há necessidade de intervenção humana para aceitar o incremento. As
correções documentais de VAL3-001 (e, opcionalmente, o endurecimento defensivo
de VAL3-002/003) podem ser tratadas em ciclo futuro sem bloquear EVO-003.

---

## 7. Limpeza

```
$ rm -rf /tmp/opencode/qaval3/     # bancos temporários e arquivos de evidência removidos
$ git status --porcelain --untracked-files=no
(saída vazia — nenhum arquivo versionado alterado)
$ git status --short
?? AGENTS.md
?? docs/        # inclui este relatório, como registro local do processo
```

O banco real do usuário `~/.network-scanner/knowledge.sqlite3` permanece
intacto (mtime anterior a esta sessão).
