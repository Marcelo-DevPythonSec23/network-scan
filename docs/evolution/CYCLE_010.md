# Ciclo 010 — Evolução: sistema de scripts e plugins

**Base:** branch `evolution/cycle-009` (HEAD `b9ce859`)
**Branch deste ciclo:** `evolution/cycle-010`
**Data:** 2026-12-01

## 1. Objetivo e mapeamento no AGENTS.md

O `AGENTS.md` §7 (Sistema de scripts e plugins) e §16 (Fase 3 — Sistema de
plugins) pedem um mecanismo de plugins inspirado no NSE do Nmap, com registro,
descoberta, carregamento controlado, metadados, categorias, parâmetros,
validação de entrada, controle de permissões, timeouts, limites de execução,
registro de evidências e resultados padronizados.

Este ciclo entrega o módulo `plugins/` com manifesto, registro, engine de
execução e o comando CLI `plugins` (list, categories, run).

| Origem | Item | Estado neste ciclo |
|---|---|---|
| §7 — Sistema de scripts e plugins | Registro, descoberta, carregamento, metadados, categorias, parâmetros, validação, permissões, timeouts, isolamento | `plugins/` completo |
| §7.1 — Categorias | discovery, audit, vuln, auth_audit, protocol, forensics, intrusive | Todas implementadas com requisitos/limites |
| §7.3 — Contrato de plugin | Identificador, nome, versão, autor, descrição, categoria, parâmetros, requisitos, permissões, limites | `PluginManifest` implementado |
| §16 — Fase 3 | Registro, descoberta, carregamento, manifestos, categorias, execução controlada, permissões, isolamento | Concluído |
| README roadmap | Sistema de scripts/plugins | Concluído |

Nenhuma mudança incompatível: o comando `plugins` é novo; os comandos
existentes mantêm o comportamento anterior. A `main` continua em `06e63aa`.

## 2. Decisões técnicas

1. **Manifesto forte.** `PluginManifest` valida identificador, nome, versão,
   autor, descrição, categoria, compatibilidade, tipo de execução e formato
   de resultado no `__post_init__`.
2. **Categorias com requisitos.** Cada categoria (discovery, audit, vuln,
   auth_audit, protocol, forensics, intrusive) define se requer autorização,
   confirmação, concorrência máxima e timeouts padrão/máximo.
3. **Engine com isolamento.** `PluginEngine.execute()` roda cada plugin em
   um `ThreadPoolExecutor` com timeout, captura exceções isoladamente e não
   deixa uma falha de plugin afetar outros.
4. **Controle de permissões.** O engine valida `requires_authorization` da
   categoria e permissões declaradas no manifesto contra as concedidas.
5. **Carregamento de diretório.** `PluginRegistry.load_from_directory()`
   carrega plugins de arquivos .py que expõem `MANIFEST` e `run`.
6. **CLI `plugins`.** Subcomandos `list`, `categories`, `run` com `--param`,
   `--authorized`, `--permission`, `--timeout` e `--format`.
7. **Sem dependência nova.** Apenas stdlib.

## 3. Arquivos

| Arquivo | Tipo | Conteúdo |
|---|---|---|
| `plugins/__init__.py` | criado | Exportação do sistema de plugins |
| `plugins/manifest.py` | criado | `PluginManifest`, `PluginParameter` |
| `plugins/registry.py` | criado | `PluginRegistry` — registro, descoberta, carregamento |
| `plugins/engine.py` | criado | `PluginEngine` — execução com permissões, timeouts, isolamento |
| `plugins/categories/__init__.py` | criado | Definições das 7 categorias com requisitos/limites |
| `examples/plugins/example_banner_check.py` | criado | Plugin de exemplo |
| `main.py` | modificado | Comando `plugins`, handler `_run_plugins`, dispatch |
| `CLI/parser.py` | modificado | Subcomando `plugins` com subcomandos list/categories/run |
| `tests/test_plugins.py` | criado | 17 testes de manifesto, registro e engine |
| `README.md` | modificado | Seção Sistema de scripts e plugins, roadmap |

`docs/`, `AGENTS.md` e este relatório permanecem fora do commit.

## 4. Testes executados (resultado real)

```
$ python3 -m compileall -q CLI main.py tests topology models assessment plugins discovery fingerprint knowledge network examples/
compileall: OK

$ python3 -m unittest discover -s tests
Ran 378 tests in 7.486s

OK
```

Baseline do ciclo anterior: 361 testes. Foram adicionados 17 testes; nenhum
teste existente foi removido ou enfraquecido.

Cobertura nova:

- `PluginParameter`: criação válida, choice sem choices rejeitado, tipo inválido rejeitado.
- `PluginManifest`: criação válida, categoria inválida rejeitada, execution type inválido rejeitado.
- `PluginRegistry`: registro, get, duplicata, categoria desconhecida, listagem por categoria, listagem de categorias.
- `PluginEngine`: execução passiva, execução com parâmetros, plugin desconhecido, autorização requerida, permissão requerida, execução múltipla.

Verificação manual:

| Cenário | Resultado observado |
|---|---|
| `plugins categories` | 7 categorias com requisitos e limites |
| `plugins list` (vazio) | lista vazia, exit 0 |
| Carregar plugin de exemplo + executar | `example.banner_check` retornou banner do servidor de teste |

## 5. Segurança

- Nenhum plugin tem acesso irrestrito ao SO; permissões validadas antes da execução.
- `auth_audit` e `intrusive` requerem autorização explícita (`--authorized`).
- `intrusive` requer confirmação do operador.
- `vuln` requer autorização.
- Timeouts e limites de concorrência por categoria.
- Isolamento de falhas: exceção de um plugin não afeta outros.
- Nenhuma dependência nova, `subprocess` ou execução dinâmica.

## 6. Limitações

- Plugins executam no mesmo processo (sem isolamento de subprocesso).
- Não há sandbox de sistema de arquivos ou rede para plugins.
- Não há assinatura/verificação de integridade de plugins.
- Não há repositório remoto de plugins; carregamento é de diretório local.
- VAL-006 (confinamento de `NETWORK_SCANNER_DB_PATH`) e merge dos ciclos
  002–010 continuam como decisões humanas pendentes.

## 7. Próximos passos

1. Revisão independente deste incremento (funcional e segurança).
2. Fase 4 — Captura e análise de tráfego (PCAP/PCAPNG).
3. Fase 5 — Avaliação avançada de vulnerabilidades.
4. Fase 6 — Inteligência e relatórios técnicos.
5. Manter decisões humanas pendentes (VAL-006 e merges).
