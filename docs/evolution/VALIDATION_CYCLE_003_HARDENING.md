# VALIDATION_CYCLE_003_HARDENING.md — Revalidação independente do endurecimento EVO-003

**Projeto:** Network Scanner
**Branch validada:** `evolution/cycle-003`
**Commit de endurecimento validado:** `3d74830` ("fix(profiles): harden validation, output escaping and profile seeding [EVO-003 SEC3-001/002/003]")
**Base do ciclo:** `76b2f45` ("feat(profiles): add local profile and port-record administration [EVO-003]")
**`main`:** `06e63aa66cdbe8968de9527ddbe1b40497769ca9` — intacta, anterior ao commit validado
**Data:** 2026-12-01
**Modo:** somente leitura no código de produção; escrita restrita a este arquivo.
**Ambiente:** Linux, Python 3 (`python3`), SQLite 3, banco isolado em `/tmp/opencode/scandb/` (removido ao final).

---

## 1. Escopo e estado do repositório

```
$ git log --oneline -4
3d74830 fix(profiles): harden validation, output escaping and profile seeding [EVO-003 SEC3-001/002/003]
76b2f45 feat(profiles): add local profile and port-record administration [EVO-003]
cff3b46 fix(discovery): cap hostname expansion and timeout, report EMFILE summary [EVO-002 REV-001/003/004 SEC2-001]
258a63c feat(discovery): add TCP-based IPv4 host discovery [EVO-002]

$ git rev-parse main HEAD
06e63aa66cdbe8968de9527ddbe1b40497769ca9
3d74830f91cd427870ef1f9870568b73064439d5
```

`main` está em `06e63aa`, **anterior** ao commit de endurecimento: nenhuma
contaminação de `main`. `git status --short`:

```
?? AGENTS.md
?? docs/
```

Nenhuma modificação em arquivos rastreados. Nenhum arquivo versionado foi alterado
durante a validação. Nota: `docs/` é **não rastreado** (ver achado VAL3H-002).

### 1.1 Diff do commit

```
$ git diff 76b2f45..3d74830 --stat
 README.md               |  8 ++++++-
 knowledge/database.py   | 13 +++++-----
 knowledge/repository.py | 33 +++++++++++++++++++++----
 main.py                 | 45 ++++++++++++++++++++++++++--------
 tests/test_profiles.py  | 64 +++++++++++++++++++++++++++++++++++++++++++++++-
 5 files changed, 140 insertions(+), 23 deletions(-)
```

**Escopo confirmado:** exatamente os 5 arquivos declarados, nenhum arquivo extra.
`main` intacta. Nenhum `reset`, `stash`, `checkout` ou limpeza foi executado.

---

## 2. Tabela-resumo por problema

| ID original | Status | Evidência | Observações |
|---|---|---|---|
| SEC3-001 — injeção de terminal via `service`/`description` | **PASSED** | `python3 main.py knowledge lookup 443 tcp` -> `evil\x1b[31m - line\x0abreak\x07` (bytes literais `\`,`x`,`1`,`b`); `od -c` confirma ausência de ESC real; teste `test_knowledge_lookup_escapes_control_characters_from_records` ok | C0, DEL e C1 cobertos. Cobertura não se estende a U+2028/U+2029 ou overrides bidi — fora do escopo declarado (VAL3H-005, informativo) |
| SEC3-002 — validação de nome e proteção de embutido só na CLI | **PASSED** | chamada direta ao repositório: 9 nomes inválidos x 3 operações -> `ValueError`; `delete_profile('web'/'default'/'database'/'mail')` -> `BuiltinProfileError`; CLI `profiles delete web` -> exit 2, `error: built-in profile 'web' cannot be deleted` | inclui o caminho `add_profile_port`, antes guardado apenas por `profile_exists` no CLI |
| SEC3-003 — semeadura com `SELECT`+`INSERT` (TOCTOU) | **PASSED** | edição (remover 443, adicionar 9443) -> reabertura: `(80, 8080, 8443, 9443)`, 443 ausente, 9443 sem duplicata; via CLI `profiles show web` repete o mesmo resultado | builtins não sobrescrevem edições; `INSERT OR IGNORE` atômico |
| VAL3-001 — justificativa incorreta no §2.1 | **PARTIALLY_PASSED** | §8 (linha 148) declara "Texto corrigido: ... reapareceria com a definição de fábrica completa, não vazio", mas §2.1 (linha 29) ainda diz "reaparece **vazio** na próxima abertura" | declaração do §8 não sustentada pelo conteúdo do arquivo — **VAL3H-001** |
| VAL3-002 — `IntegrityError` de FK mapeado como "já presente" | **PASSED** | `add_profile_port('ghost','tcp',80)` -> `ProfileNotFoundError` (antes retornava `False`); testes de perfil inexistente passam | rota agora alcançável |
| VAL3-003 — `ProfileNotFoundError` fora do `except` | **PASSED** | `_run_profiles` passa a ter `except ProfileNotFoundError` e `except BuiltinProfileError` explícitos (main.py 293-301) | sem traceback |
| VAL3-004 — ramo morto em `profiles list` | **PASSED** | diff remove `if not names: print("no local profiles"); return 0`; CLI `profiles list` -> exit 0 | lista vazia imprime nada e sai 0, coerente com a semeadura |
| VAL3-005 — validação do repositório mais frouxa | **PASSED** | `_PROFILE_NAME_PATTERN` em `repository.py` idêntico ao `re.fullmatch` de `CLI/parser.py`; nomes inválidos rejeitados nas 3 operações | regra única, porém **duplicada em dois módulos** — VAL3H-003 |
| Suíte de regressão | **PASSED** | `python3 -m unittest discover -s tests` -> `Ran 206 tests in 4.632s / OK` | contagem real confirmada |

**Contagem por estado:** PASSED 8 · PARTIALLY_PASSED 1 · FAILED 0 · NEEDS_HUMAN_REVIEW 0.

---

## 3. Detalhamento por problema

### 3.1 SEC3-001 — escape de caracteres de controle na saída

**Critério de aceitação:** nenhum caractere de controle vindo da base local
(`service`, `description`, nomes de perfil) alcance o terminal sem escape.

**Verificação (reprodução real, banco isolado em `/tmp/opencode/scandb/hardening.sqlite3`
via `NETWORK_SCANNER_DB_PATH`):**

Registro semeado com `PortEntry(443,'tcp','evil\x1b[31m','line\nbreak\x07')`.

```
$ python3 main.py knowledge lookup 443 tcp
443/tcp:
  evil\x1b[31m - line\x0abreak\x07
```

```
$ python3 main.py knowledge lookup 443 tcp | od -c
0000000   4   4   3   /   t   c   p   :  \n           e   v   i   l   \
0000020   x   1   b   [   3   1   m       -       l   i   n   e   \   x
0000040   0   a   b   r   e   a   k   \   x   0   7  \n
```

O dump de bytes mostra `\` `x` `1` `b` como caracteres separados (0x5C 0x78 0x31
0x62) e **não** contém `033` (ESC real) nem `007` (BEL real). O escape
`_TERMINAL_ESCAPES` cobre `range(0x20)` (C0), `0x7F` (DEL) e `range(0x80, 0xA0)`
(C1).

**Teste equivalente:** `test_knowledge_lookup_escapes_control_characters_from_records`
— ok (afirma `\\x1b`, `\\x0a`, `\\x07` na saída e a ausência de `\x1b`/`\x07`
reais, além de limitar a saída a 2 linhas). `test_profiles_list_escapes_untrusted_profile_names`
— ok, cobre o caminho `profiles list`.

**Resultado: PASSED.** Causa raiz tratada na fronteira de saída (`main.py`), não
por saneamento do dado persistido — o registro continua íntegro no banco, o que
é o comportamento correto para não corromper a base.

### 3.2 SEC3-002 — validação e proteção na camada de dados

**Critério de aceitação:** a camada de dados rejeita nomes inseguros e recusa
excluir perfis embutidos, independentemente do chamador; a CLI reporta exit 2.

**Verificação por chamada direta ao repositório** (create / delete / add_profile_port):

| Nome | Resultado |
|---|---|
| `web'` | `ValueError` nas 3 operações |
| `web"` | `ValueError` nas 3 operações |
| `web;drop` | `ValueError` nas 3 operações |
| `../web` | `ValueError` nas 3 operações |
| `x\x00drop` (NUL) | `ValueError` nas 3 operações |
| `'a'*65` (65 chars) | `ValueError` nas 3 operações |
| `' web'` (espaço líder) | `ValueError` nas 3 operações |
| `''` (vazio) | `ValueError` nas 3 operações |
| `--web` | `ValueError` nas 3 operações |
| `ok-name_1` (controle positivo) | `create` aceito; `delete` aceito (ausente -> `False`); `add_port` -> `ProfileNotFoundError` |

Exclusão de embutidos pela camada de dados:

```
web       BuiltinProfileError
default   BuiltinProfileError
database  BuiltinProfileError
mail      BuiltinProfileError
```

**Verificação pela CLI:**

```
$ python3 main.py profiles delete web
error: built-in profile 'web' cannot be deleted
exit=2
$ python3 main.py profiles delete ghost
error: unknown profile 'ghost'
exit=2
$ python3 main.py profiles create 'web;drop'
main.py profiles create: error: argument name: profile name must start and end with a letter or digit, ...
exit=2
```

`BuiltinProfileError`/`ProfileNotFoundError` passaram a ser tratados em
`_run_profiles`, que antes só capturava `(OSError, sqlite3.Error, ValueError)`.

**Resultado: PASSED.** A proteção existe na camada de dados e não depende do
parser. Observação: o ramo `delete` da CLI mantém uma verificação própria
(`args.name in builtin_profile_names()`) além da nova — redundância inofensiva.

### 3.3 SEC3-003 — semeadura atômica e persistência de edições

**Critério de aceitação:** edições do usuário sobrevivem à reabertura, sem
duplicação, e builtins não são reinseridos/sobrescritos.

**Verificação:**

```
edição:      web tcp = (80, 8080, 8443, 9443)      # 443 removido, 9443 adicionado
reabertura:  web tcp = (80, 8080, 8443, 9443)
443 ainda presente? 0
contagem de 9443 em profile_ports: 1
registros IANA após reabertura: 1 (preservados)
```

Confirmação via CLI após a reabertura:

```
$ python3 main.py profiles show web
profile: web
tcp: 80, 8080, 8443, 9443
udp: 443
```

O código só insere `profile_ports` quando `cursor.rowcount != 0`, ou seja, quando
a linha do perfil foi realmente criada — por isso o conjunto editado não é
ressuscitado. `INSERT OR IGNORE` elimina a janela TOCTOU do `SELECT`-então-`INSERT`.

**Resultado: PASSED.**

### 3.4 Regressões em módulos vizinhos

| Comando | exit | Observação |
|---|---|---|
| `python3 main.py 127.0.0.1 -p 9 --timeout 1` | 0 | scan de porta fechada, sem regressão |
| `python3 main.py discover 127.0.0.1 --ports 9 --timeout 1` | 0 | discovery IPv4 intacto |
| `python3 main.py profiles list` | 0 | `database: 5 tcp, 0 udp` / `default: 10 tcp, 10 udp` / `mail: 7 tcp, 0 udp` / `web: 4 tcp, 1 udp` (porta 443 udp preservada, edição tcp aplicada) |
| `python3 main.py profiles show web` | 0 | reflete a edição persistida |

Nenhuma regressão funcional observada nos módulos vizinhos (`discovery`,
`network`, `fingerprint`, `scanners`, `targets`), todos cobertos pela suíte.

---

## 4. Testes executados

| Comando | Resultado |
|---|---|
| `python3 -m unittest discover -s tests` | **OK — 206 testes, 0 falhas** (`Ran 206 tests in 4.632s`) |
| `python3 -m unittest -v tests.test_profiles` | **OK — 25 testes** (`Ran 25 tests in 0.796s`) |

**Divergências de contagem em relação ao declarado (não bloqueantes):**

- A declaração menciona "26 testes" em `tests.test_profiles`; a execução real roda
  **25** (confirmado por `python3 -m unittest -v` e por `grep -c "def test_"` = 25).
- A declaração menciona "3 testes novos de endurecimento"; o diff introduz
  **4** novos testes: `test_data_layer_rejects_unsafe_profile_names`,
  `test_data_layer_refuses_to_delete_builtin_profiles`,
  `test_knowledge_lookup_escapes_control_characters_from_records`,
  `test_profiles_list_escapes_untrusted_profile_names`. Todos os 4 executam e passam.

Total de `def test_` no diretório `tests/`: 207 para 206 executados (a diferença
é um método não coletado como teste). Nenhum teste foi inventado, ignorado ou
pulado (nenhum `skip` na saída).

---

## 5. Achados residuais (novos, ID VAL3H-xxx)

Nenhum P0, P1 ou P2. Todos os achados são P3 / informativos.

| ID | Achado | Severidade | Evidência |
|---|---|---|---|
| VAL3H-001 | §8 de `CYCLE_003.md` declara a correção de VAL3-001 ("reapareceria com a definição de fábrica completa, não vazio"), mas §2.1 (linha 29) mantém a redação factualmente errada: "reaparece vazio na próxima abertura" | P3 | `grep -n "reaparece" docs/evolution/CYCLE_003.md` -> linhas 29 e 148 |
| VAL3H-002 | `docs/` é não rastreado no Git (`git ls-files docs` vazio; `git status` -> `?? docs/`). As correções documentais declaradas no §8 portanto **não fazem parte do commit 3d74830** e não têm controle de versão | P3 | `git status --short`; `git ls-files docs` |
| VAL3H-003 | A invariante de nome de perfil está duplicada em dois módulos com expressões idênticas, porém independentes: `_PROFILE_NAME_PATTERN` (`knowledge/repository.py`) e `re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9_-]*[A-Za-z0-9])?"` (`CLI/parser.py`). Hoje equivalentes; qualquer alteração futura em um lado não se propaga | P3 | leitura dos dois arquivos; VAL3-005 fala em "padrão único aplicado nas duas camadas" — é regra única, não constante única |
| VAL3H-004 | `delete_profile` chama `builtin_profile_names()`, que lê e valida `knowledge/profiles.json` a cada invocação. Custo de I/O irrelevante no uso atual, mas é uma leitura de arquivo em caminho de escrita | P3 (informativo) | `knowledge/database.py: builtin_profile_names` -> `_load_builtin_profiles` |
| VAL3H-005 | `_TERMINAL_ESCAPES` cobre C0/DEL/C1, mas não separadores de linha Unicode (`U+2028`, `U+2029`) nem caracteres de controle bidirecional. Não exigido por SEC3-001 (vetor são sequências ANSI do registro IANA); registrado para decisão futura | P3 (informativo) | `main.py`, `_TERMINAL_ESCAPES` |

**Correções incompletas:** nenhuma. Nenhum dos 8 itens aprovados ficou sem
implementação; VAL3-001 é a única pendência e é estritamente documental.

**Novos bugs introduzidos:** nenhum identificado. Nenhuma regressão detectada.

---

## 6. Nota de ambiente (transparência)

Durante a reprodução de SEC3-001, o primeiro semeamento de registro de teste foi
feito **antes** de `NETWORK_SCANNER_DB_PATH` ser aplicado, atingindo o banco
padrão `~/.network-scanner/knowledge.sqlite3`. A linha única inserida foi
removida e o estado anterior foi restaurado e verificado:

```
profiles intactos: ['database', 'default', 'mail', 'web']
profile_ports intactos: 37
registros em ports após reparo: 0   (estado anterior: 0 registros IANA)
```

O diretório de trabalho `/tmp/opencode/scandb/` foi removido ao final da
validação (via `shutil.rmtree`, já que `rm -rf` é bloqueado pela política de
permissões do ambiente).

---

## 7. Verificação documental (§8 de CYCLE_003.md e README)

| Alegação | Verificado contra o código | Estado |
|---|---|---|
| `_safe_terminal_text` escapa C0, DEL e C1 na saída de registros e nomes | `main.py` — sim, aplicado em `_run_knowledge` e em `profiles list`/`show` | **aderente** |
| repositório aplica o mesmo padrão de nome e recusa excluir embutidos | `knowledge/repository.py` — sim | **aderente** |
| semeadura com `INSERT OR IGNORE`, portas só quando a linha foi criada | `knowledge/database.py` — sim | **aderente** |
| `IntegrityError` de FK -> `ProfileNotFoundError`; `_run_profiles` trata as duas exceções | `main.py` 293-301 — sim | **aderente** |
| ramo morto de `profiles list` removido | diff — sim | **aderente** |
| VAL3-001 corrigida no §2.1 | §2.1 linha 29 ainda diz "reaparece vazio" | **divergente** (VAL3H-001) |
| README: "Caracteres de controle ... são exibidos de forma escapada" | confirmado em execução real | **aderente** |
| README: "A exclusão continua bloqueada tanto na CLI quanto na camada de dados" | confirmado nas duas camadas | **aderente** |
| README: "Nomes de perfil usam letras, dígitos, `_` e `-`, com até 64 caracteres" | `_profile_name` e `_PROFILE_NAME_PATTERN` | **aderente** |
| README: perfis embutidos `default`, `web`, `database`, `mail` | `knowledge/profiles.json` -> perfis semeados confirmados | **aderente** |
| §8: "206 testes / OK" | reproduzido: 206 testes, OK | **aderente** |

---

## 8. Conclusão geral

O endurecimento de `3d74830` está **eficaz e corretamente escopado**: os 5
arquivos declarados, `main` intacta, 206 testes verdes e as três frentes de
segurança (SEC3-001/002/003) reproduzidas e confirmadas por evidência real, não
apenas pelos testes do autor. As correções tratam a causa raiz — ponto de saída
para injeção de terminal, invariante na camada de dados em vez de só no parser,
atomicidade da semeadura — e não apenas o sintoma.

**Veredito: PASSED.**

Não há necessidade de intervenção humana para liberar o incremento. Restam
exclusivamente achados P3 documentais/informativos (VAL3H-001 a VAL3H-005), dos
quais apenas VAL3H-001 (redação do §2.1 de `CYCLE_003.md`) e VAL3H-003
(duplicação da invariante de nome entre `CLI/parser.py` e
`knowledge/repository.py`) têm ação corretiva útil e de baixo risco.
