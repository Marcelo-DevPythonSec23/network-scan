# SECURITY REVIEW — CICLO 003 (EVO-003)

## 1. Escopo, versão e ferramentas

| Item | Valor |
|---|---|
| Repositório | `/home/marcelo/projetos/scan` |
| Branch | `evolution/cycle-003` |
| Base | `cff3b46` |
| Commit do incremento | `76b2f454ca9b9d49d8e23b02c19a593855aa1b6e` |
| Working tree | limpo quanto a arquivos de produção (`git status`: apenas `AGENTS.md` e `docs/` não rastreados) |
| Data da revisão | 2026-12-01 |
| Stack | Python 3.12.3 · SQLite 3.45.1 · stdlib (`sqlite3`, `argparse`, `urllib`) |
| Superfície auditada | `CLI/parser.py`, `main.py`, `knowledge/database.py`, `knowledge/repository.py`, `README.md`, `tests/test_profiles.py` |
| Arquivos alterados no incremento | 6 (`git diff cff3b46..76b2f45 --name-only`) |

**Ferramentas executadas:** `git diff` (revisão manual completa do patch, 743 inserções / 42
remoções), `python3 -m unittest discover -s tests -q` (202 testes), sondas manuais via API
(`KnowledgeDatabase`, `PortRepository`) e via CLI (`main.py profiles …`,
`main.py knowledge lookup …`).

**Ferramentas NAO executadas (indisponíveis no ambiente):** `bandit`, `semgrep`, `gitleaks`,
`pip-audit` — nenhum instalado. Nenhum resultado de scanner automatizado é afirmado neste
relatório; a análise é manual e baseada em evidência real reproduzível. **Marcado como
NEEDS_HUMAN_REVIEW** o item de verificação automatizada de segredos/dependências.

**Limitações metodológicas:**
- Somente leitura no código de produção. Escritas restritas a bancos de teste sob
  `NETWORK_SCANNER_DB_PATH=/tmp/opencode/*.sqlite3` (todos removidos ao final) — o banco padrão
  do usuário (`~/.network-scanner/knowledge.sqlite3`) **não foi tocado**; `knowledge/profiles.json`
  permanece inalterado (`git status` limpo), e a semeadura foi testada por monkeypatch do loader,
  sem editar o arquivo real.
- Sem varredura de rede, sem testes contra terceiros, sem execução de `--update-knowledge`
  (exige rede); a superfície IANA foi avaliada por meio da injeção de `PortEntry` adversariais no
  caminho de renderização.
- A corrida (TOCTOU) na semeadura foi testada com 8 aberturas concorrentes do banco; **não foi
  reproduzida** — o achado correspondente é classificado com base em análise estática do patch.

---

## 2. Tabela-resumo por severidade

| Severidade | Quantidade | IDs |
|---|---|---|
| CRITICAL | 0 | — |
| HIGH | 0 | — |
| MEDIUM | 0 | — |
| LOW | 3 | SEC3-001, SEC3-002, SEC3-003 |
| INFORMATIONAL | 2 | SEC3-004, SEC3-005 |

---

## 3. Achados

### SEC3-001 — Injeção de saída de terminal via registro IANA em `knowledge lookup`

- **Componente:** `main.py::_run_knowledge` (linhas ~282-296), com origem dos dados em
  `knowledge/repository.py::replace_iana_entries` / `get_port_knowledge`.
- **Severidade:** LOW (P3) · **Confiança:** ALTA (reproduzido em laboratório)

**Descrição.** `_run_knowledge` imprime `entry.service` e `entry.description` diretamente em
`print()` sem saneamento de caracteres de controle. Os registros da tabela `ports` são populados
a partir do registro IANA por `update_knowledge()` → `fetch_iana_ports()` →
`replace_iana_entries()` (nenhum desses pontos filtra nem normaliza `service`/`description`).
Assim, sequências de escape ANSI, CR e LF contidas em um registro IANA alcançam o terminal
sem tratamento.

**Reprodução (evidência real).** Injeção de dois `PortEntry` adversariais no caminho de renderização:

```
$ python3 - <<'EOF'
evil=[PortEntry(80,"tcp","svc\x1b[31mRED\x1b[0m","d\x1b[2J"),
      PortEntry(80,"tcp","a\rb","x\ninjected-line")]
with patch("main.PortRepository") as M:
    M.return_value.get_port_knowledge.return_value=evil
EOF
rc= 0
RAW: '80/tcp:\n  svc\x1b[31mRED\x1b[0m - d\x1b[2J\n  a\rb - x\ninjected-line\n'
ANSI passthrough: True | CR passthrough: True | embedded LF: 4
```

`get_port_knowledge` em si é **parametrizado e somente leitura** (verificado: `WHERE port = ?
AND protocol = ?`, com `(port, protocol)`; `mtime` do banco inalterado pela consulta).

**Impacto.** Injeção de saída (CWE-116): apagar/sobrescrever a tela, falsificar linhas de saída
semelhantes a prompts, quebrar a parsabilidade da saída por scripts que consumam `stdout`, e —
em terminações mais permissivas — reagir a sequências específicas do emulador. **Não** constitui
execução remota de código no hospedeiro.

**Condições necessárias e probabilidade.** É preciso (a) executar `--update-knowledge` para
popular `ports` e (b) que o registro retornado contenha caracteres de controle. O transporte é
HTTPS com guarda de origem (mitigação do Ciclo 001 intacta, ver seção 5), e o banco é `0600`; o
vetor realista é dado IANA hostil/corrompido ou um registro já presente localmente.
Probabilidade geral: baixa.

**Recomendação.** Sanear na renderização e/ou na ingestão: rejeitar ou neutralizar caracteres de
controle (ESC, CR, LF, NUL e demais C0) em `service`/`description` em `replace_iana_entries`
(falha explícita) e, em `_run_knowledge`, sanitizar antes de imprimir. Impõe-se manter
`get_port_knowledge` parametrizado.

**Critério de validação.** Um `PortEntry` com `service="a\x1b[2Jb"` e `description="c\r\nd"`
ingerido por `replace_iana_entries` é rejeitado com `ValueError` (ou é normalizado), e a saída de
`knowledge lookup` não contém ESC nem CR.

---

### SEC3-002 — Validação de nome de perfil mais fraca na camada de repositório (defesa em profundidade)

- **Componente:** `knowledge/repository.py::_validate_profile_name` e `main.py::_run_profiles`
  (guarda de exclusão de embutidos).
- **Severidade:** LOW (P3) · **Confiança:** ALTA (reproduzido)

**Descrição.** A CLI (`CLI/parser.py::_profile_name`) aplica
`re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9_-]*[A-Za-z0-9])?")` com limite de 64 caracteres. A
camada de repositório valida apenas "não vazio e sem espaços nas bordas". Consequências observadas:

```
create_profile("' OR 1=1--")                 -> criado
create_profile("x'; DROP TABLE profiles;--") -> criado
create_profile('" OR ""="')                  -> criado
create_profile("x\0drop")                    -> criado, ARMAZENADO como "x" (length(name)=1)
delete_profile("web")                        -> True  (perfil embutido removido pelo repositório)
```

**Não há injeção de SQL:** todas as consultas usam placeholders `?` (verificado: após
`create_profile("x'; DROP TABLE profiles;--")` as tabelas `ports`, `profiles`, `profile_ports`
permanecem intactas e `SELECT COUNT(*) FROM profiles` = 10). O que se observa são três problemas
distintos de validação, não de injeção:

1. **Colisão por truncamento de NUL** — SQLite armazena `"x\0drop"` como `"x"` (comprimento 1).
   Dois nomes distintos colidem em um único registro, o que pode causar confusão de identidade e
   resultados ambíguos em operações subsequentes.
2. **Guarda de "embutido" só existe na CLI** — a invariante de dados ("perfil embutido não é
   deletável") está em `main.py`, não no repositório. `PortRepository.delete_profile("web")`
   remove um perfil embutido sem obstáculo.
3. **Ausência de limite de tamanho** na API — nomes arbitrariamente longos são aceitos.

**Impacto.** Hoje limitado: a CLI é o único consumidor e valida corretamente, portanto nenhum
desses caminhos é alcançável pelo usuário final. O risco materializa-se quando um novo consumidor
(API HTTP, plugin, MCP, automação) chamar `PortRepository` diretamente — aí a validação mais
fraca torna-se a única, e a proteção de embutidos é silenciosamente contornada.

**Condições necessárias e probabilidade.** Requer um consumidor não-CLI do repositório.
Probabilidade atual: baixa. Exceção: a truncagem de NUL é uma falha de normalização real na
camada de dados, independente de consumidor.

**Recomendação.** Mover a validação forte (`_profile_name`) para o repositório, rejeitando NUL
e impondo o mesmo limite de 64 caracteres; e deslocar a guarda de embutido para `delete_profile`
e remoção de portas no repositório, de modo que a CLI seja uma camada de apresentação e não a
única detentora da invariante.

**Critério de validação.** `create_profile("x\0drop")`, `create_profile("' OR 1=1--")` e
`delete_profile("web")` levantam `ValueError` no repositório, e há teste de regressão cobrindo os
três casos.

---

### SEC3-003 — Semeadura de perfis com `INSERT` simples após `SELECT` (TOCTOU)

- **Componente:** `knowledge/database.py::_seed_profiles` (linhas ~161-186).
- **Severidade:** LOW (P3) · **Confiança:** MÉDIA (análise estática; não reproduzido)

**Descrição.** A versão base usava `INSERT OR IGNORE`, inerentemente seguro contra concorrência.
O incremento substituiu por `SELECT 1 …` seguido de `INSERT INTO profiles …` sem `OR IGNORE`,
introduzindo uma janela TOCTOU: se outro processo inserir o mesmo perfil entre o `SELECT` e o
`INSERT`, o `INSERT` levanta `sqlite3.IntegrityError`.

**Reprodução tentada.** 8 threads abrindo `KnowledgeDatabase()` simultaneamente sobre o mesmo
arquivo: **0 erros** (o lock do SQLite serializa e a janela é muito estreita). Achado, portanto,
não reproduzido — classificado por análise do diff.

**Impacto.** Falha segura, não corrupção: `IntegrityError` (subclasse de `sqlite3.Error`) é
capturada por `_run_profiles`/`_run_knowledge`, que retornam código 2 com a mensagem
"error: could not access local profile knowledge: …", sem traceback. O efeito é um erro espúrio e
transitório em aberturas concorrentes (ex.: dois `profiles list` em paralelo), com recuperação na
tentativa seguinte.

**Condições e probabilidade.** Requer aberturas concorrentes do mesmo banco com inserção
simultânea do mesmo perfil embutido. Probabilidade: baixa.

**Recomendação.** Restaurar `INSERT OR IGNORE INTO profiles (name) VALUES (?)` dentro do laço
(custo zero, preserva a semântica "não sobrescreve" já verificada) ou capturar
`sqlite3.IntegrityError` e tratar como "já existe".

**Critério de validação.** Teste de concorrência com N threads abrindo o banco simultaneamente
não produz exceções; `_seed_profiles` mantém comportamento idempotente.

---

### SEC3-004 — Perfis embutidos são editáveis e alimentam diretamente a varredura (INFORMATIONAL)

- **Componente:** `main.py::_run_profiles` (`add`/`remove`), `CLI/parser.py` (help text),
  `main.py` linhas ~414-422 (`--profile` na varredura).
- **Severidade:** INFORMATIONAL · **Confiança:** ALTA

**Descrição.** A CLI permite editar perfis embutidos (bloqueando apenas a exclusão), e
`get_ports(args.profile, args.mode)` é usado para derivar a lista de portas da varredura
(`main.py:422`). Remover uma porta de um perfil embutido reduz silenciosamente a cobertura da
varredura sem qualquer aviso ou confirmação:

```
$ python3 main.py profiles remove default tcp 22   # rc=0, sem confirmação
```

**Impacto.** Degradação silenciosa de cobertura de varredura por engano do operador (não é falha
de confidencialidade ou integridade do sistema, mas afeta a qualidade da evidência produzida —
relevante dado o §8.2 "Regras de evidência" do AGENTS.md).

**Recomendação.** Exibir aviso explícito ao editar perfil embutido ("built-in profile — edits
change scan coverage") e/ou sinalizar perfis alterados na listagem (`profiles list`).

**Critério de validação.** A saída de `profiles remove` sobre perfil embutido contém o aviso;
`profiles list` distingue perfis alterados.

---

### SEC3-005 — Verificações automatizadas não executadas (INFORMATIONAL / NEEDS_HUMAN_REVIEW)

- **Componente:** processo de auditoria.
- **Severidade:** INFORMATIONAL · **Confiança:** ALTA

Bandit, Semgrep, Gitleaks e pip-audit não estão instalados no ambiente; nenhuma verificação
automatizada de segredos, de padrões inseguros ou de dependências vulneráveis foi executada.
Além disso, `AGENTS.md` e `docs/` estão **não rastreados** no Git (`??`), de modo que `AGENTS.md`
§3.4/§9/§10/§11/§14 foi lido mas não está versionado no commit auditado.

**Recomendação.** Executar `bandit -r .`, `gitleaks detect` e auditoria de dependências em
ambiente com as ferramentas disponíveis; versionar `AGENTS.md`.

**Critério de validação.** Saída dos scanners anexada a este documento em revisão subsequente.

---

## 4. Integridade transacional e de banco (verificado, sem achado)

| Verificação | Resultado | Evidência |
|---|---|---|
| Consultas parametrizadas em `knowledge/repository.py` | **OK** | Todas as escritas/leituras usam `?`; após `create_profile("x'; DROP TABLE profiles;--")` as 3 tabelas permanecem intactas |
| Operações de escrita em transação | **OK** | `with self.database.connection:` em `create_profile`, `delete_profile`, `add_profile_port`, `remove_profile_port`, `_seed_profiles`, `replace_iana_entries` |
| Falha no meio deixa estado consistente | **OK** | `profiles.json` malformado (ValueError / JSONDecodeError / OSError) gera falha segura antes de qualquer escrita; `PRAGMA integrity_check` = `ok`, tabelas presentes |
| Exclusão com cascade | **OK** | `PRAGMA foreign_keys = ON` + `REFERENCES profiles(name) ON DELETE CASCADE`; após `delete_profile("cascade_t")` com 2 portas: `orphan_rows=0`, `profile_rows=0` |
| Inserção de órfão bloqueada | **OK** | `INSERT INTO profile_ports VALUES ('ghost','tcp',80)` levanta `sqlite3.IntegrityError` |
| Perfil embutido não deletável pelo CLI | **OK** | `builtin_profile_names()` retorna `('database','default','mail','web')`; o bloqueio ocorre em `main.py` antes do delete (ver SEC3-002 para a ressalva de localização) |
| Semeadura não sobrescreve edições | **OK** | `remove_profile_port("web","udp",443)` resulta em `()`; após reabrir o banco continua `()` (não ressuscita), enquanto `web/tcp` permanece com 4 portas semeadas |
| Semeadura não duplica | **OK** | `INSERT` só executado quando o `SELECT` não encontra; perfil novo (`custom_p`, 8080/tcp) sobrevive à reabertura |

**Nota sobre o bloqueio de embutidos:** os nomes embutidos reais são `database`, `default`,
`mail`, `web` (um primeiro teste usou `web-basic`, inexistente, e retornou "unknown profile").
O bloqueio funciona pelo caminho correto — `main.py` consulta `builtin_profile_names()`, derivado
de `profiles.json` validado, antes de deletar. A ressalva está na localização da guarda (somente
na CLI), registrada em SEC3-002.

**Portas e protocolos (verificado, sem achado):** porta `0`, `65536`, `-5` e `1.0`, `"80"` e
`True` rejeitados com `ValueError`; protocolos `TCP`, `sctp`, `None` e `"tcp;--"` rejeitados;
limites `1` e `65535` aceitos.

---

## 5. Estado das mitigações dos Ciclos 001/002 (todas intactas)

| Mitigação | Estado | Evidência |
|---|---|---|
| **SEC-001/015** — validação de `NETWORK_SCANNER_DB_PATH` (`..`, `%2f`, `%5c`) | **INTACTA** | `default_database_path()` mantém as três verificações (`_reject_percent_encoded_separators`; partes `..` em `raw`/`expanded`/`normalized`) |
| **SEC-014** — rejeição de symlink no caminho do banco | **INTACTA** | `_reject_symlinked_override` com `os.path.islink` no arquivo e no pai imediato, inalterada |
| Permissão `0600` do banco | **INTACTA** | `os.open(self.path, os.O_RDWR \| os.O_CREAT, 0o600)`; verificado em laboratório: `-rw------- … .sqlite3` em todos os bancos de teste criados |
| **Guarda de redirect IANA** | **INTACTA** | `_validate_iana_origin(url, redirect=…)` aplicada em `redirect_request()` e após o download, restrita ao host HTTPS IANA |
| Aviso de bind não-loopback | **INTACTO** | `main.py:318-321` — aviso "binding to a non-loopback address exposes this …" |
| Tratamento EMFILE/ENFILE | **INTACTO** | `_FILE_DESCRIPTOR_ERRNOS` em `discovery/tcp.py`, `discovery/udp.py`, `discovery/hosts.py`; re-raise explícito em `main.py` (linhas ~162, ~182, ~457, ~486) |
| Semeadura não corrompe o banco | **INTACTA** | `PRAGMA integrity_check` = `ok` após falhas de `profiles.json` |
| Suite de regressão | **202 testes, OK** | `python3 -m unittest discover -s tests -q` resulta em "Ran 202 tests in 4.541s … OK" |

---

## 6. Cobertura por área (A–F)

- **A. Credenciais e segredos:** nenhum segredo, token ou credencial introduzido no diff;
  `README.md` alterado apenas em documentação de uso. Verificação automatizada de segredos não
  executada (SEC3-005).
- **B. Autenticação e autorização:** N/A — a aplicação é uma CLI local mono-usuário, sem
  autenticação. A autorização efetiva é a permissão do banco (`0600`), verificada intacta.
- **C. APIs e integrações:** a única integração externa é o fetch IANA, com guarda de redirect
  intacta. `knowledge lookup` é offline, parametrizado e somente leitura (verificado: `mtime`
  inalterado). Nenhuma interpretação de registro como serviço ativo — a saída diz "no local
  records" ou lista metadados locais, sem varredura implícita.
- **D. Segurança de agentes de IA:** N/A — nenhuma skill, MCP, plugin ou delegação de agente na
  superfície do incremento; sem execução dinâmica (`eval`/`exec`/`subprocess` ausentes do diff);
  sem novo I/O de arquivos além da leitura de `profiles.json` já existente e do banco `0600`.
- **E. Dependências e infraestrutura:** zero dependências novas (apenas stdlib); sem path traversal
  novo (o nome de perfil não é usado em nenhuma operação de filesystem); sem vazamento de recursos
  novos (o contexto `with KnowledgeDatabase()` é usado em todos os handlers).
- **F. Testes de segurança:** sondas adversariais manuais executadas conforme a tabela abaixo;
  scanners automatizados indisponíveis (SEC3-005).

### Entradas adversariais testadas (todas rejeitadas sem traceback e sem escrita)

| Entrada | Resultado |
|---|---|
| Nome `a'b`, `a"b`, `a;b`, `a/b`, `../etc`, quebra de linha, 70 caracteres, espaços nas bordas | `rc=2`, `ArgumentTypeError` — rejeitado |
| Nome `--x` | `rc=2` (argparse interpreta como opção) — rejeitado |
| NUL via API | camada API — ver SEC3-002 |
| Nomes válidos extremos: 1 caractere e 64 caracteres | `rc=0`, criados |
| `UP_per-case_9` | `rc=0`, criado |
| Porta `0`, `65536`, `-5` | `rc=2` — rejeitadas |
| Porta `1` e `65535` | aceitas |
| Protocolo `sctp`, `TCP` | `rc=2` — rejeitados |
| Duplicatas (`create`/`add` repetidos) | `rc=1`, mensagem clara, sem exceção |
| Alvos inexistentes (`show`/`delete`/`add`/`remove` de perfil ghost) | `rc=2`, "error: unknown profile" |
| Injeção SQL (`' OR 1=1--`, `x'; DROP TABLE profiles;--`) | Sem efeito no schema; ver SEC3-002 |

Nenhum teste produziu traceback no `stderr` capturado; nenhuma escrita ocorreu em banco ou arquivo
fora de `/tmp/opencode`.

---

## 7. Riscos residuais e necessidade de revisão humana

1. **Verificação automatizada ausente** (SEC3-005): bandit, semgrep, gitleaks e pip-audit
   indisponíveis. Requer execução humana em ambiente apropriado antes de fechar o ciclo.
2. **Sanitização de saída** (SEC3-001): a decisão entre rejeitar ou normalizar caracteres de
   controle em registros IANA é uma escolha de produto — precisa de aprovação humana antes de
   alterar `replace_iana_entries` (impacta dados já ingeridos).
3. **Endurecimento da camada de repositório** (SEC3-002): mover a validação e a guarda de
   embutido para `PortRepository` altera a arquitetura de validação e exige aprovação humana, por
   envolver múltiplas camadas.
4. **Confinamento do override `NETWORK_SCANNER_DB_PATH`**: permanece deliberadamente não
   implementado, aguardando aprovação humana explícita (documentado em
   `_reject_symlinked_override`). Nenhuma mudança foi feita neste ciclo.
5. A escalada de SEC3-002 e SEC3-004 para MEDIUM deve ser reavaliada **antes** de qualquer novo
   consumidor do `PortRepository` (API, plugin, MCP) ou de distribuição da CLI.

---

## 8. Veredito

# APROVADO COM RESSALVAS

O incremento EVO-003 **não introduz vulnerabilidades CRITICAL, HIGH ou MEDIUM**. Toda a nova
superfície de escrita em banco usa consultas parametrizadas e transações atômicas; a exclusão em
cascade com `foreign_keys ON` foi verificada funcionalmente; a semeadura não sobrescreve edições
do usuário e falha de forma segura diante de `profiles.json` malformado, sem corromper o banco;
as validações de nome, protocolo e porta da CLI rejeitam todas as entradas adversariais testadas
sem traceback e sem escrita; e as mitigações dos Ciclos 001/002 (validação do DB path, permissão
`0600`, guarda de redirect IANA, aviso de bind, tratamento EMFILE) permanecem intactas, com os
202 testes declarados confirmados em OK.

As ressalvas são três achados LOW e dois INFORMATIONAL, nenhum explorável pelo usuário final
através da CLI: injeção de saída de terminal a partir de registros IANA (SEC3-001); validação mais
fraca na camada de repositório, com truncamento de NUL e guarda de embutido apenas na CLI
(SEC3-002); e semeadura com `INSERT` simples sujeita a TOCTOU, que falha de forma segura
(SEC3-003). Recomenda-se corrigir SEC3-002 e SEC3-003 antes de qualquer evolução que exponha o
repositório a novos consumidores, e SEC3-001 quando a ingestão IANA for endurecida.

**Itens que exigem revisão humana:** executar a verificação automatizada ausente (SEC3-005);
decidir a política de saneamento de registros IANA (SEC3-001); e aprovar a realocação das
invariantes de validação para a camada de dados (SEC3-002).
