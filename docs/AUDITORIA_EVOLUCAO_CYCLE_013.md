# Auditoria Técnica e Evolução Contínua — Network Scanner

**Data:** 06/12/2026
**Branch:** `evolution/cycle-013`
**Commit base:** `9ce3eeb`
**Ambiente:** Linux, Python 3.12.3 (projeto requer 3.10+)
**Natureza do documento:** relatório local — **não** versionado no Git.

---

## 1. Resumo executivo

Foi realizada auditoria técnica completa do Network Scanner (15.713 linhas de
Python, 100% biblioteca padrão, zero dependências externas) seguida de evolução
incremental com correções verificadas por testes.

| Métrica | Valor |
|---|---|
| Testes antes | 439 OK |
| Testes depois | **441 OK** (+2 regressão) |
| Problemas de segurança corrigidos | 1 (P1: falha de plugin silenciada) |
| Bugs corrigidos | 2 (parser do `scan`; `None` na lista de plugins) |
| Imports não usados removidos | 12 |
| Regressões introduzidas | 0 |
| Dependências adicionadas | 0 |

**Estado final:** evolução publicada na branch `evolution/cycle-013`.

---

## 2. Estado inicial do projeto

- **Estrutura:** 12 pacotes (`CLI`, `discovery`, `fingerprint`, `knowledge`,
  `network`, `models`, `topology`, `assessment`, `plugins`, `traffic`, `vuln`,
  `reporting`) + `main.py` (2.093 linhas) e 11 módulos de teste.
- **Comandos CLI:** 12 subcomandos de observação/análise + 4 de comunicação.
- **Dependências:** nenhuma externa (confirmado por varredura de imports:
  socket, struct, ssl, sqlite3, json, csv, dataclasses, typing, etc.).
- **Testes:** 439 passando (`unittest`, loopback + mocks, sem rede externa).
- **Documentação:** README completo (atualizado nesta sessão), ciclos 002–013.

### Verificações de ambiente

- `ruff`, `flake8`, `pylint`, `mypy`, `bandit`, `semgrep`, `pip`:
  **indisponíveis** no ambiente. A análise estática foi feita com script
  próprio baseado em `ast` (busca por `except` genéricos, `pass` silencioso,
  `print` em módulos de domínio e imports não usados).

---

## 3. Arquitetura analisada

### 3.1 Separação de responsabilidades (AGENTS.md §5.1)

| Camada | Módulos | Situação |
|---|---|---|
| Interface/aplicação | `CLI/`, `main.py` | Adequada; apresentação centralizada |
| Domínio (modelos) | `models/`, `discovery/result.py`, `fingerprint/*` | Adequada; dataclasses frozen com validação |
| Engines operacionais | `discovery/`, `fingerprint/`, `traffic/`, `topology/`, `vuln/`, `assessment/` | Adequada |
| Infraestrutura | `network/`, `knowledge/` | Adequada |
| Extensibilidade | `plugins/` | Adequada (manifesto + engine com permissões) |
| Apresentação estruturada | `CLI/output.py` | Adequada (serializadores isolados) |

### 3.2 Fluxo de dados

```
CLI → parser (validação) → orquestrador (main.py)
    → engines (probes/decisão) → modelos (frozen dataclasses)
    → serializadores (CLI/output.py) → stdout | stderr
```

Confirmação: módulos de domínio **não** contêm `print` de resultados — exceto
`network/interactive.py:54`, que emite notificação de peer UDP para **stderr**
(decisão de design aceitável: diagnóstico de sessão, não resultado).

### 3.3 Qualidade do código

- **Tratamento de exceções:** 27 ocorrências de `except` genérico/`pass`
  mapeadas e analisadas individualmente; a maioria é justificável
  (`_run_ordered_jobs` propaga exceções de worker como resultado;
  decodificadores de tráfego são best-effort por design).
- **Logging:** `main.py` usa `logger` em 16 pontos.
- **Determinismo:** saída ordenada por IP/porta, confirmada por testes.

---

## 4. Problemas identificados

| ID | Sev | Componente | Descrição | Evidência |
|---|---|---|---|---|
| AEC-001 | P1 | `plugins/registry.py:134` | Falha de carregamento de plugin silenciada por `except Exception: pass`, violando AGENTS.md §14 ("nunca ocultar erros") e mascarando plugins maliciosos/quebrados | Análise AST: `except + pass` |
| AEC-002 | P2 | `CLI/parser.py:863` | `main.py scan 127.0.0.1 -p 9` falhava com "unrecognized arguments": a palavra `scan` era consumida como target posicional, deixando o alvo órfão | Reproduzido: rc=2 |
| AEC-003 | P2 | `plugins/registry.py:134` | `load_from_directory` adicionava `get_plugin(stem)` → `None` na lista quando `manifest.identifier` diferia do nome do arquivo | Teste de regressão |
| AEC-004 | P3 | 8 módulos | 12 imports não usados (código morto): prejudicam manutenibilidade | Análise AST |

---

## 5. Melhorias implementadas

### 5.1 AEC-001 — Falha de plugin não é mais silenciada

**Antes:**
```python
except Exception:
    # Plugins com erro de carregamento são ignorados silenciosamente
    pass
```

**Depois:**
```python
except Exception as exc:
    # Um plugin não carregável não impede os demais, mas a falha
    # NÃO é silenciada: fica registrada como evidência para o
    # operador (AGENTS.md §14).
    # Exception exclui KeyboardInterrupt/SystemExit (BaseException),
    # que devem interromper a execução normalmente.
    logger.warning(
        "plugin %s não carregado: %s: %s",
        path.name, type(exc).__name__, exc or type(exc).__name__,
    )
```

Adicionado `logging` + `logger` ao módulo. Docstring atualizada.

### 5.2 AEC-003 — Lista de plugins sem `None`

`load_from_directory` agora usa o manifest retornado por
`load_from_module_path` em vez de `get_plugin(path.stem)`.

### 5.3 AEC-004 — Limpeza de imports

Removidos 12 imports não usados em `assessment/security.py`,
`fingerprint/os_fingerprint.py`, `main.py`, `plugins/engine.py`,
`plugins/registry.py`, `reporting/report.py`, `topology/collector.py`,
`topology/graph.py`, `traffic/capture.py`, `traffic/decoders.py`,
`vuln/checks.py`. Verificado que nenhum era usado em anotações de tipo.

### 5.4 AEC-002 — Parser do `scan`

Corrigido no commit `9ce3eeb` (anterior a esta auditoria, verificado aqui):
`parse_args` agora remove o literal `scan` antes de repassar ao parser de
scan. Verificado com 5 permutações de argumentos, todas rc=0.

---

## 6. Decisões arquiteturais

1. **`except Exception` (não lista específica) no carregamento de plugins.**
   Um plugin pode levantar qualquer exceção durante o import (RuntimeError,
   ZeroDivisionError...). Isolamento correto exige capturar `Exception`, que
   exclui `KeyboardInterrupt`/`SystemExit` (BaseException). A diferença de
   segurança está no **registro em log**, não na lista de exceções.
2. **Imports locais preservados** em `reporting/report.py`
   (`from reporting.models import ExecutionRecord` dentro do método) —
   funcionais e pré-existentes; não alterados para evitar risco.
3. **Sem novas dependências.** Todas as correções usam stdlib.

---

## 7. Resultados dos testes

```
$ python3 -m compileall -q .
(sem saída — todos os módulos compilam)

$ python3 -m unittest discover -s tests
Ran 441 tests in 7.745s

OK
```

Novos testes (`tests/test_plugins.py`):

- `test_failed_plugin_does_not_block_others_and_is_logged` — plugin válido
  carrega apesar do quebrado; warning registrado com evidência.
- `test_failed_plugin_does_not_raise` — diretório só com plugin quebrado
  não levanta exceção.

Verificações funcionais adicionais (loopback):

| Verificação | Resultado |
|---|---|
| `scan` com 5 permutações de argumentos | 5/5 rc=0 |
| Escape de fórmula CSV (`=cmd`, `-test`, `@x`) | apóstrofo aplicado no CSV; JSON preserva original |
| Todos os 12 comandos `--help` | 12/12 rc=0 |
| `--format json` em 6 comandos de observação | 6/6 documentos válidos |
| `--format csv` em 6 comandos de observação | 6/6 cabeçalho + linhas |

---

## 8. Análise de segurança

### Controles verificados (sem regressão)

| Controle | Estado |
|---|---|
| Zero dependências externas | Confirmado |
| Escape de terminal (`_safe_terminal_text`) | Presente em knowledge/profiles/services/http/scan/discover |
| Escape de fórmula CSV | Confirmado funcional (teste manual acima) |
| TLS sem validação explícita (`[cert not validated]`) | Presente no `http` |
| EMFILE/ENFILE re-levantados | Presente em tcp/udp/http/hosts |
| Banco SQLite com `0o600` | Confirmado em `knowledge/database.py` |
| Isolamento de plugins (timeout, permissões) | Confirmado em `plugins/engine.py` |
| `scan` text-only para `--os-fingerprint`/`--update-knowledge` | Confirmado no parser |

### Achados de segurança tratados

- **AEC-001 (P1):** falha de plugin agora é registrada com evidência —
  operador passa a ter visibilidade de plugins que não carregaram.

### Riscos residuais

- **Análise estática automatizada indisponível** (bandit/semgrep ausentes):
  a auditoria de segurança depende de revisão manual + AST próprio.
- **`--os-fingerprint` baseado em banner** pode ser forçado; confiança
  limitada a 0.6 por design.
- **Captura de tráfego ao vivo** requer root; sem privilégios, retorna erro
  claro por design.

---

## 9. Benchmarks

| Operação | Tempo |
|---|---|
| `scan` 1 porta | 0.26 s |
| `scan` perfil `web` (~10 portas) | 0.23 s |
| `discover` /30 (2 hosts) | 0.26 s |
| `discover` /29, 3 portas, 4 workers | 0.26 s |
| Suíte completa (441 testes) | 7.7 s |

Observação: tempos dominados pelo startup do interpretador (~0.11 s por
invocação medida isoladamente). Nenhuma otimização de desempenho foi
necessária; os limites existentes (1024 hosts, 32 portas, timeouts,
concorrência ≤128) permanecem adequados.

---

## 10. Limitações conhecidas

- Scan de portas aceita apenas alvo único (não varre CIDR completo).
- Captura ao vivo requer root (raw sockets).
- PCAPNG não suportado (apenas PCAP clássico).
- Saída estruturada sem schema versionado.
- `NETWORK_SCANNER_DB_PATH` sem confinamento a diretório base
  (VAL-006 — decisão humana pendente).
- Merge dos ciclos 002–013 para `main` não realizado (decisão humana).

---

## 11. Recomendações futuras

1. Instalar ferramentas de análise estática (ruff/bandit) quando o ambiente
   permitir, e executar auditoria automatizada.
2. Versionar o schema JSON/CSV quando houver consumidores estáveis.
3. Considerar suporte a PCAPNG.
4. Resolver VAL-006 (confinamento do DB path) com decisão humana.
5. Avaliar merge para `main` com revisão humana.

---

## 12. Estado final do projeto

- Branch `evolution/cycle-013`, commit com as correções desta auditoria.
- 441 testes OK, zero regressões.
- Relatório local em `docs/` (não versionado).
- Publicação na branch correspondente no GitHub confirmada.

