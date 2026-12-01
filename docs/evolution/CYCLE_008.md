# Ciclo 008 — Evolução: topologia e inventário de rede

**Base:** branch `evolution/cycle-007` (HEAD `fac1b8f`)
**Branch deste ciclo:** `evolution/cycle-008`
**Data:** 2026-12-01

## 1. Objetivo e mapeamento no AGENTS.md

O `AGENTS.md` §10 (Topologia e inteligência de ativos) e §16 (Fase 1 — Topologia
e inventário) pedem transformar resultados individuais em uma visão correlacionada
da rede, com modelos de ativos, relações entre dispositivos e representação
lógica de topologia. O roadmap do README coloca como próximo item após o
EVO-007: topologia e inventário.

Este ciclo entrega o comando `topology`, que correlaciona resultados de
`discover`, `scan`, `services` e `--os-fingerprint` em um grafo lógico de ativos
e relações, com exportação JSON/CSV.

| Origem | Item | Estado neste ciclo |
|---|---|---|
| §10 — Topologia e inventário | Modelos de ativos, relações, correlação | `models/` (Asset, Relationship, Observation) + `topology/` (grafo, coletor) |
| §12 — Resultados e evidências | Identificador, alvo, evidência, confiança, limitações | Todos os modelos registram evidência, método, confiança, timestamp |
| §13 — Saída e relatórios | Text, JSON, CSV; separação stdout/stderr | Comando `topology` com `--format` |
| §16 — Fase 1 | Modelos de ativos, relações, correlação, grafo | Concluído |
| README roadmap | Topologia e inventário | Concluído |

Nenhuma mudança incompatível: o comando `topology` é novo; os comandos
existentes mantêm o comportamento anterior. A `main` continua em `06e63aa`.

## 2. Decisões técnicas

1. **Modelos desacoplados.** `models/` contém `Asset`, `Relationship` e
   `Observation` — dataclasses frozen com validação em `__post_init__`. Não
   dependem dos modelos de resultado dos comandos (`ScanResult`, etc.).
2. **Grafo simples.** `topology/graph.py` implementa `TopologyGraph` com nós
   (ativos) e arestas (relações), indexados para navegação rápida, com
   serialização para dict/JSON e exibição em texto.
3. **Coleta de correlação.** `topology/collector.py` converte resultados
   existentes (`HostResult`, `ScanResult`, `ServiceIdentification`,
   `OSFingerprint`) em ativos e relações do grafo. Não executa probes por conta
   própria; apenas correlaciona evidências já observadas.
4. **Comando CLI `topology`.** Executa discovery, scan (portas do perfil
   default ou explícitas), opcionalmente services e os-fingerprint, e constrói
   o grafo. Saída em text/json/csv.
5. **Relações honestas.** `same-network` apenas para mesmo /24; `shares-os`
   apenas quando há fingerprint de SO; nunca inventa conexões entre hosts na
   mesma sub-rede sem evidência.
6. **Confiança limitada.** SO máximo `probable` (0.6); serviço `high` (0.9) /
   `medium` (0.7); scan `open` (0.8) / `closed` (0.5).
7. **Sem dependência nova.** Apenas stdlib (`json`, `collections`, `typing`,
   `dataclasses`, `datetime`).

## 3. Arquivos

| Arquivo | Tipo | Conteúdo |
|---|---|---|
| `models/__init__.py` | criado | Re-exportação de Asset, Relationship, Observation |
| `models/asset.py` | criado | Modelo de ativo de rede |
| `models/relationship.py` | criado | Modelo de relação entre ativos |
| `models/observation.py` | criado | Modelo de observação técnica |
| `topology/__init__.py` | criado | Exportação de TopologyGraph e build_topology_from_scan_results |
| `topology/graph.py` | criado | Grafo de topologia, serialização, resumo |
| `topology/collector.py` | criado | Coleta e correlação de resultados de scan |
| `main.py` | modificado | Comando `topology`, handler `_run_topology`, dispatch |
| `CLI/parser.py` | modificado | Subcomando `topology` com opções e `--format` |
| `tests/test_models.py` | criado | 9 testes de modelos |
| `tests/test_topology.py` | criado | 12 testes de grafo e coletor |
| `README.md` | modificado | Estado atual, seção Topologia e inventário, roadmap |

`docs/`, `AGENTS.md` e este relatório permanecem fora do commit.

## 4. Testes executados (resultado real)

```
$ python3 -m compileall -q CLI main.py tests topology models discovery fingerprint knowledge network
compileall: OK

$ python3 -m unittest discover -s tests
Ran 339 tests in 7.040s

OK
```

Baseline do ciclo anterior: 318 testes. Foram adicionados 21 testes; nenhum
teste existente foi removido ou enfraquecido.

Cobertura nova:

- Modelos: criação válida, rejeição de IDs vazios, confiança inválida, porta
  inválida, tipo de relação inválido.
- Grafo: add/get asset, add/relationship, neighbors, duplicata atualiza
  last_seen, to_dict/to_json, summary.
- build_topology_from_scan_results: hosts, scan results, contagem de ativos e
  relações.
- Coletores: discovery, scan, services, os-fingerprint, collect_all combinado.

Verificação manual em loopback:

| Cenário | Resultado observado |
|---|---|
| `topology 127.0.0.1 --ports 9 --timeout 1` | 2 ativos, 2 relações, resumo em stderr |
| `topology ... --format json` | JSON válido com assets e relationships |
| `topology ... --format csv` | CSV com cabeçalho e linhas de ativos e relações |

## 5. Segurança

- Nenhuma dependência, `subprocess` ou execução dinâmica introduzidos.
- Não executa probes por conta própria; apenas correlaciona resultados existentes.
- Não grava no SQLite; apenas leitura de modelos em memória.
- Relações `same-network` limitadas a mesmo /24; nenhuma inferência de conexão
  sem evidência.
- Confiança limitada para evitar falsos positivos.
- Separação stdout/stderr preservada (documento em stdout, resumo em stderr).

## 6. Limitações

- Grafo em memória; não persiste no SQLite nesta versão.
- Uma execução do `topology` faz seus próprios probes (discovery + scan);
  não correlaciona automaticamente com execuções anteriores.
- `same-network` baseado apenas em /24; não usa dados de roteamento reais.
- Sem histórico de execuções nem correlação temporal entre runs.
- Sem verificação de vulnerabilidades (Fase 2).
- VAL-006 (confinamento de `NETWORK_SCANNER_DB_PATH`) e merge dos ciclos
  002–008 continuam como decisões humanas pendentes.

## 7. Próximos passos

1. Revisão independente deste incremento (funcional e segurança).
2. Fase 2 — Avaliação de segurança (verificações de configurações inseguras,
   protocolos obsoletos, análise TLS, interfaces expostas).
3. Fase 3 — Sistema de scripts/plugins.
4. Manter decisões humanas pendentes (VAL-006 e merges).
