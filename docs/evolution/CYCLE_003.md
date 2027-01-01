# Ciclo 003 — Evolução: administração de perfis e registros locais

**Base:** branch `evolution/cycle-002` (HEAD `cff3b46`), incremento EVO-002 validado
**Branch deste ciclo:** `evolution/cycle-003`
**Data:** 2026-12-01

## 1. Objetivo e mapeamento no AGENTS.md

O roadmap do README (item 1) e o `AGENTS.md` §9/§16 pedem que a infraestrutura
SQLite existente evolua de forma controlada, preservando perfis e permitindo
administrar registros locais. Este ciclo entrega a interface de linha de
comando que faltava para isso.

| Origem | Item | Estado neste ciclo |
|---|---|---|
| §9 — banco de dados e conhecimento local | Administrar perfis e registros com transações e integridade | Comandos `profiles` e `knowledge` implementados |
| §11 — CLI | Interface consistente e mensagens compreensíveis | Subcomandos com ajuda própria, validação e códigos 0/1/2 |
| §16 Fase 1→2 | Melhoria dos perfis de conhecimento | Perfis editáveis, protegidos contra sobrescrita |
| README roadmap #1 | Interface para administrar perfis e registros locais | Concluído |

Não houve alteração incompatível: o scan, a descoberta de hosts e os comandos de
comunicação mantêm o comportamento anterior. A `main` continua intacta.

## 2. Decisões técnicas

1. **Perfis embutidos são editáveis, mas não excluíveis.** O usuário pode
   acrescentar ou remover portas de `default`, `web`, `database` e `mail`, mas a
   exclusão é recusada com exit 2. Sem essa guarda, excluir um perfil embutido
   faria a semeadura recriá-lo na próxima abertura com a definição de fábrica
   completa, descartando silenciosamente as edições feitas pelo usuário.
2. **Semeadura por perfil, não por banco inteiro.** `_seed_profiles` só insere um
   perfil embutido quando ele ainda não existe. Edições feitas pelo usuário
   deixam de ser ressuscitadas a cada conexão, e perfis novos acrescentados ao
   `profiles.json` em versões futuras ainda são incluídos na próxima abertura.
   O arquivo `knowledge/profiles.json` permanece a definição de fábrica; o banco
   é a cópia editável.
3. **Operações transacionais e explícitas.** Criar, excluir, adicionar e remover
   portas usam uma transação SQLite por operação. Exclusão de perfil remove as
   associações via `ON DELETE CASCADE` (chave estrangeira já habilitada).
4. **Validação em duas camadas.** O parser valida nome (`[A-Za-z0-9]`, `_`, `-`,
   até 64 caracteres), protocolo (`tcp`/`udp`) e porta (1–65535); o repositório
   repete as validações essenciais para que chamadas internas não dependam do
   parser.
5. **Códigos de saída distinguem configuração de conflito.** Perfil inexistente,
   exclusão de embutido e entradas inválidas retornam 2; conflitos de estado
   (perfil já existente, porta já presente ou ausente) retornam 1; sucesso
   retorna 0.
6. **Consulta não é evidência.** `knowledge lookup` lê apenas a base local e não
   acessa a rede; a saída reafirma que um registro da IANA é uma atribuição de
   serviço, não prova de serviço ativo (§8.2).
7. **Nenhuma dependência nova e nenhuma mudança na política do
   `NETWORK_SCANNER_DB_PATH`.** A decisão humana VAL-006 continua pendente e não
   foi antecipada por este ciclo.

## 3. Arquivos

| Arquivo | Tipo | Conteúdo |
|---|---|---|
| `knowledge/database.py` | modificado | Validação central do `profiles.json`, `builtin_profile_names()` e semeadura por perfil |
| `knowledge/repository.py` | modificado | `profile_exists`, `create_profile`, `delete_profile`, `add_profile_port`, `remove_profile_port`, `ProfileNotFoundError` |
| `CLI/parser.py` | modificado | Subcomandos `profiles` e `knowledge`, `_profile_name`, despacho |
| `main.py` | modificado | `_run_profiles`, `_run_knowledge`, `_print_unknown_profile`, despacho por comando |
| `tests/test_profiles.py` | criado | 21 testes de parser, repositório, persistência e fluxo CLI |
| `README.md` | modificado | Estado atual, uso dos comandos, arquitetura, limitações, testes e roadmap |

`docs/`, `AGENTS.md` e este relatório permanecem fora do commit, como registros
locais do processo.

## 4. Testes executados (resultado real)

```
$ python3 -m compileall -q CLI discovery fingerprint knowledge network tests main.py
compileall: OK

$ python3 -m unittest discover -s tests
Ran 202 tests in 4.475s

OK
```

Baseline do ciclo anterior: 181 testes. Foram adicionados 21 testes; nenhum
teste existente foi removido ou enfraquecido.

Cobertura nova:

- Parser: todas as ações de `profiles`, `knowledge lookup`, nomes inválidos,
  protocolo e porta inválidos.
- Repositório: criação/exclusão idempotente, adição/remoção de portas, edição de
  perfis embutidos, perfil inexistente, valores inválidos e cascade.
- Persistência: edições sobrevivem à reabertura do banco; semeadura não duplica
  nem sobrescreve perfis existentes.
- Fluxo CLI: list/show, round-trip create/add/remove/delete, proteção de
  embutidos, erros de configuração e de operação, consulta de registros e falha
  de banco sem traceback.

Verificações manuais com execução real (banco temporário em `/tmp/opencode`):

| Comando | Resultado observado |
|---|---|
| `profiles --help` | Ajuda com as seis ações, sem banner |
| `profiles list` | `database: 5 tcp, 0 udp`, `default: 10 tcp, 10 udp`, `mail: 7 tcp, 0 udp`, `web: 4 tcp, 1 udp` |
| `profiles create lab` → `add lab tcp 9000` → `show lab` → `remove` → `delete` | Sequência completa; `tcp: 9000` e depois `(none)` |
| `profiles delete web` | `error: built-in profile 'web' cannot be deleted`; exit 2 |
| `profiles create "bad name"` | erro de validação do nome; exit 2 |
| `knowledge lookup 443 tcp` | `no local records for 443/tcp`; exit 0 |
| `main.py 127.0.0.1 -p 9 --timeout 1` | `TCP/9: closed`; exit 0 (sem regressão) |

## 5. Segurança

- Nenhuma dependência, socket, `subprocess` ou execução dinâmica introduzidos.
- Entradas validadas antes de qualquer escrita; nomes, protocolos e portas têm
  limites explícitos.
- Toda escrita ocorre em transação; falhas preservam o estado anterior.
- O banco continua com criação `0600` e as validações de override do Ciclo 001
  permanecem intactas.
- Nenhum registro é interpretado como prova de serviço ativo; a consulta é
  somente leitura e offline.
- Exclusão de perfil embutido é recusada, evitando estados surpreendentes.

## 6. Limitações

- Não há renomear perfil, importação/exportação em lote nem saída JSON.
- Nomes são case-sensitive; `Web` e `web` são perfis distintos.
- Alterações no `knowledge/profiles.json` não atualizam perfis já existentes no
  banco; apenas perfis embutidos novos são incluídos.
- `knowledge lookup` mostra somente o que já foi baixado via
  `--update-knowledge`; não consulta a IANA.
- A política do `NETWORK_SCANNER_DB_PATH` (VAL-006) continua como decisão humana
  pendente.

## 7. Próximos passos

1. Revisão independente deste incremento (agente Revisor/QA, §3.3/§3.6).
2. Identificação de serviços observados com evidência e confiança (roadmap #1).
3. Saída estruturada (JSON/CSV) antes de relatórios.
4. Manter a decisão humana sobre `NETWORK_SCANNER_DB_PATH` (VAL-006).

## 8. Correções pós-revisão (2026-12-01)

As revisões independentes (`VALIDATION_CYCLE_003.md` e
`SECURITY_REVIEW_CYCLE_003.md`) registraram achados P3 e informativos. As
correções abaixo foram aplicadas no mesmo incremento, com testes de regressão.

| Achado | Correção | Teste de regressão |
|---|---|---|
| SEC3-001 — injeção de terminal via `service`/`description` da IANA | `_safe_terminal_text` escapa caracteres de controle (C0, DEL, C1) antes de imprimir registros e nomes não confiáveis | `test_knowledge_lookup_escapes_control_characters_from_records`, `test_profiles_list_escapes_untrusted_profile_names` |
| SEC3-002 — validação de nome só na CLI; `delete_profile` removia embutido na camada de dados | O repositório aplica o mesmo padrão de nome do parser e recusa excluir perfis embutidos com `BuiltinProfileError` | `test_data_layer_rejects_unsafe_profile_names`, `test_data_layer_refuses_to_delete_builtin_profiles` |
| SEC3-003 — `SELECT` seguido de `INSERT` na semeadura (TOCTOU) | Semeadura usa `INSERT OR IGNORE` e só insere portas quando a linha foi criada | testes de persistência e reabertura existentes (`test_user_edits_survive_reopening_the_database`, `test_builtin_profiles_are_not_duplicated_when_reopened`) |
| VAL3-001 — justificativa incorreta no §2.1 | Texto corrigido: sem a proteção o perfil reapareceria com a definição de fábrica completa, não vazio | verificação documental |
| VAL3-002/003 — mapeamento de FK e exceção fora do `except` | `IntegrityError` de FK é reconvertido em `ProfileNotFoundError`; `_run_profiles` trata explicitamente `ProfileNotFoundError` e `BuiltinProfileError` | cobertura indireta pelos testes de perfil inexistente |
| VAL3-004 — ramo morto em `profiles list` | Removido; a semeadura garante os perfis embutidos | verificação de código |
| VAL3-005 — validação do repositório mais frouxa que o parser | Padrão único aplicado nas duas camadas | `test_data_layer_rejects_unsafe_profile_names` |

Resultado após as correções:

```
$ python3 -m unittest discover -s tests
Ran 206 tests in 4.562s

OK
```

Observações de segurança não bloqueantes:

- SEC3-004 (perfis embutidos editáveis) foi mantido como comportamento
  deliberado e agora está explicitado no README; a edição afeta o scan com
  `--profile` e é reversível com `profiles remove/add`.
- SEC3-005 (scanners automatizados ausentes) continua NEEDS_HUMAN_REVIEW por
  depender de ferramentas externas não instaladas no ambiente.

## 9. Fechamento dos residuais VAL3H (2026-12-01)

| Achado | Ação | Evidência |
|---|---|---|
| VAL3H-001 — §2.1 com justificativa incorreta | §2.1 agora explica que a exclusão de um embutido faria a semeadura recriá-lo com a definição de fábrica completa, descartando edições | leitura do §2.1 |
| VAL3H-003 — invariante de nome duplicada | `MAX_PROFILE_NAME_LENGTH` e `PROFILE_NAME_PATTERN` movidos para `knowledge/models.py`; `CLI/parser.py` e `knowledge/repository.py` importam a mesma definição | `grep -rn "PROFILE_NAME_PATTERN" CLI knowledge` |
| VAL3H-004 — `builtin_profile_names()` relê o JSON a cada escrita | Mantido: a leitura é pequena e garante que a lista de fábrica acompanhe o arquivo; sem impacto mensurável no uso atual | nota de decisão |
| VAL3H-005 — escapes não cobrem U+2028/U+2029/bidi | Mantido: o vetor de SEC3-001 são sequências ANSI/C0 de registros IANA; separadores Unicode não alteram o terminal na maioria dos emuladores. Registrado para decisão futura | nota de decisão |

Resultado após o fechamento:

```
$ python3 -m unittest discover -s tests
Ran 206 tests in 4.645s

OK
```
