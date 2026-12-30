# Ciclo 013 — Evolução: relatório técnico e inventário de ativos

**Base:** branch `evolution/cycle-012` (HEAD `6e3fef0`)
**Branch deste ciclo:** `evolution/cycle-013`
**Data:** 2026-12-01

## 1. Objetivo e mapeamento no AGENTS.md

O `AGENTS.md` §10 (Topologia e inteligência de ativos) e §16 (Fase 6 —
Inteligência e relatórios) pedem inventários consolidados, correlação de
ativos, relações entre dispositivos, histórico de observações e relatórios
técnicos. O roadmap do README coloca como último item: inteligência e
relatórios técnicos.

Este ciclo entrega o módulo `reporting/` com inventário de ativos, histórico
de execuções e geração de relatórios técnicos, mais o comando CLI `report`
(generate, inventory).

| Origem | Item | Estado neste ciclo |
|---|---|---|
| §10 — Topologia e inteligência | Modelos de ativos, correlação de resultados, histórico | `reporting/` (AssetRecord, ExecutionRecord, ObservationHistory) |
| §12 — Resultados e evidências | Identificador, alvo, evidência, confiança, timestamp | Modelos de reporting com todos os campos |
| §13 — Saída e relatórios | Relatórios técnicos, histórico de execuções, exportação | Comando `report` com `--format` |
| §16 — Fase 6 | Inventário consolidado, correlação, relatórios técnicos | Concluído |
| README roadmap | Inteligência e relatórios técnicos | Concluído |

Nenhuma mudança incompatível: o comando `report` é novo; os comandos
existentes mantêm o comportamento anterior. A `main` continua em `06e63aa`.

## 2. Decisões técnicas

1. **Inventário consolidado.** `AssetInventory` agrega ativos por endereço IP,
   mesclando serviços, portas abertas, informações de SO e contagem de
   observações entre execuções.
2. **Histórico de execuções.** `ExecutionRecord` registra cada execução com
   comando, target, hosts scanados, portas probeadas, achados, vulnerabilidades
   e status.
3. **Relatório técnico.** `TechnicalReport` consolida inventário, contagem de
   achados por severidade, vulnerabilidades por severidade e histórico.
4. **Saída em múltiplos formatos.** text/json/csv para inventário e relatório.
5. **Comando `report`.** Subcomandos `generate` (relatório completo) e
   `inventory` (apenas inventário de ativos).
6. **Sem dependência nova.** Apenas stdlib (`json`, `datetime`, `dataclasses`,
   `typing`).

## 3. Arquivos

| Arquivo | Tipo | Conteúdo |
|---|---|---|
| `reporting/__init__.py` | criado | Exportação do módulo de reporting |
| `reporting/models.py` | criado | AssetRecord, ExecutionRecord, ObservationHistory |
| `reporting/inventory.py` | criado | AssetInventory, generate_inventory_report |
| `reporting/report.py` | criado | TechnicalReport, generate_report |
| `main.py` | modificado | Comando `report`, handler `_run_report`, dispatch |
| `CLI/parser.py` | modificado | Subcomando `report` com subcomandos generate/inventory |
| `tests/test_reporting.py` | criado | 19 testes de modelos, inventário e relatório |
| `README.md` | modificado | Estado atual, seção Relatório técnico, roadmap |

`docs/`, `AGENTS.md` e este relatório permanecem fora do commit.

## 4. Testes executados (resultado real)

```
$ python3 -m compileall -q CLI main.py tests topology models assessment plugins traffic vuln reporting discovery fingerprint knowledge network examples/
compileall: OK

$ python3 -m unittest discover -s tests
Ran 439 tests in 7.836s

OK
```

Baseline do ciclo anterior: 420 testes. Foram adicionados 19 testes; nenhum
teste existente foi removido ou enfraquecido.

Cobertura nova:

- Modelos: AssetRecord, ExecutionRecord, ObservationHistory (criação válida,
  rejeição de IDs vazios, status inválido, confiança inválida).
- Inventário: add/atualizar ativo, mesclar serviços e portas, to_dict,
  summary, contagem de ativos/execuções/observações.
- Relatório: add_execution, add_asset, add_finding, add_vulnerability,
  to_dict, to_json, summary, ordenação por severidade.
- Geração: JSON e CSV para relatório e inventário.

Verificação manual em loopback:

| Cenário | Resultado observado |
|---|---|
| `report inventory --target 127.0.0.1 --ports 9 --timeout 1` | Inventário com ativos descobertos |
| `report generate --target 127.0.0.1 --ports 9 --timeout 1 -v` | Relatório técnico com resumo |
| `report ... --format json\|csv` | JSON/CSV válido |

## 5. Segurança

- Nenhuma exploração, autenticação, força bruta ou alteração de estado do alvo.
- Nenhuma dependência, `subprocess` ou execução dinâmica introduzidos.
- Não grava no SQLite; apenas leitura de modelos em memória.
- Relatórios contêm apenas dados observados, sem inferências não fundamentadas.

## 6. Limitações

- Inventário em memória; não persiste no SQLite nesta versão.
- Uma execução do `report` faz seus próprios probes; não correlaciona
  automaticamente com execuções anteriores armazenadas.
- Não há armazenamento persistente de histórico entre execuções.
- Não há correlação temporal avançada entre ativos.
- VAL-006 (confinamento de `NETWORK_SCANNER_DB_PATH`) e merge dos ciclos
  002–013 continuam como decisões humanas pendentes.

## 7. Próximos passos

1. Revisão independente deste incremento (funcional e segurança).
2. Versionar o schema da saída estruturada quando houver consumidores estáveis.
3. O roadmap do README está completamente implementado (fases 0–6).
4. Manter decisões humanas pendentes (VAL-006 e merges).
