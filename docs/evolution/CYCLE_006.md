# Ciclo 006 — Evolução: saída estruturada (JSON/CSV)

**Base:** branch `evolution/cycle-005` (HEAD `cd93748`)
**Branch deste ciclo:** `evolution/cycle-006`
**Data:** 2026-12-01

## 1. Objetivo e mapeamento no AGENTS.md

O `AGENTS.md` §11 exige "possibilidade de exportar resultados" e
"compatibilidade com automações por shell"; §16 (Fase 6) lista exportação
estruturada e relatórios. O roadmap do README colocava a saída estruturada como
próximo item após o EVO-005. Este ciclo entrega `--format text|json|csv` para os
comandos de observação.

| Origem | Item | Estado neste ciclo |
|---|---|---|
| §11 — CLI | Exportar resultados e integrar com shell | `--format json|csv` em `scan`, `discover`, `services`, `http` |
| §16 — Fase 6 | Exportação estruturada | JSON nativo e CSV achatado |
| §8.2 — evidência | Método, observação e limitações | Evidências/limitações preservadas nos documentos |
| README roadmap #1 | Saída estruturada antes de relatórios | Concluído |

Nenhuma mudança incompatível: sem `--format`, o comportamento textual anterior
permanece. `--os-fingerprint` e `--update-knowledge` continuam exigindo
`--format text` porque não produzem um documento estruturado. A `main` continua
em `06e63aa` e o merge dos ciclos 002–006 segue pendente de decisão humana.

## 2. Decisões técnicas

1. **Domínio sem apresentação.** `CLI/output.py` contém `OutputFormat`,
   constantes de campos, funções `*_row` e `render_rows`. Os modelos
   (`ScanResult`, `HostResult`, `ServiceIdentification`, `HttpObservation`)
   permanecem independentes de JSON/CSV.
2. **Um documento por execução.** As linhas são acumuladas e renderizadas ao
   final, preservando a ordem determinística da saída textual. Não há streaming;
   o volume é limitado pelos tetos já existentes (1024 hosts, 32 portas etc.).
3. **JSON com tipos nativos.** `json.dumps(..., ensure_ascii=False, indent=2)`
   preserva números, `null`, listas, objetos e Unicode. `reason`/`detail`
   ausentes continuam `null`, não `""`, para não fingir um valor observado.
4. **CSV achatado.** Listas de evidências, cabeçalhos HTTP e TLS viram uma única
   célula legível (`metodo: observação; ...`), porque CSV não representa
   aninhamento sem duplicar linhas. O cabeçalho usa os mesmos nomes do JSON.
5. **Escape de fórmula no CSV.** Células que começam com `=`, `+`, `-`, `@`,
   tabulação ou retorno de carro recebem `'` inicial, mitigando injeção de
   fórmula em planilhas. É uma transformação de apresentação; o JSON mantém o
   valor original.
6. **stdout limpo.** Em JSON/CSV, só o documento vai para stdout. Banner, resumos
   e erros vão para stderr. Isso exigiu mover o banner para stderr também no
   `scan`, que antes o imprimia em stdout.
7. **`discover` estruturado inclui todos os hosts observados.** No texto, hosts
   `unresponsive` só aparecem com `-v`; no documento eles são registros
   explícitos. O estado continua descrito como observação, não como prova de que
   o host esteja desligado.
8. **Sem dependência nova.** Somente `csv`, `io`, `json` e `typing` da
   biblioteca padrão.

## 3. Arquivos

| Arquivo | Tipo | Conteúdo |
|---|---|---|
| `CLI/output.py` | criado | `OutputFormat`, campos, `scan_row`/`host_row`/`service_row`/`http_row`, `render_rows`, escape CSV |
| `CLI/parser.py` | modificado | `--format` nos quatro comandos de observação e validação text-only |
| `main.py` | modificado | coleta/renderização de linhas nos quatro handlers e banner em stderr no modo estruturado |
| `tests/test_output.py` | criado | 30 testes de parser, serialização, JSON/CSV e fluxos |
| `README.md` | modificado | estado atual, seção de saída estruturada, arquitetura, limitações, testes, roadmap |

`docs/`, `AGENTS.md` e este relatório permanecem fora do commit.

## 4. Testes executados (resultado real)

```
$ python3 -m compileall -q CLI main.py tests
compileall: OK

$ python3 -m unittest discover -s tests
Ran 300 tests in 6.302s

OK
```

Baseline do ciclo anterior: 270 testes. Foram adicionados 30 testes; nenhum
teste existente foi removido ou enfraquecido.

Cobertura nova:

- Parser: default `text`, aceitação de `json`/`csv`, formato inválido,
  `--os-fingerprint`/`--update-knowledge` somente em texto.
- Linhas: tipos nativos, `null` opcional, aninhamento de evidências,
  cabeçalhos, TLS e limitações.
- JSON: números/`null`/Unicode preservados, fórmula não escapada, lista vazia.
- CSV: cabeçalho, achatamento, escape de `= + - @ TAB CR`, células comuns
  intactas, documento vazio.
- Fluxos: `scan`, `discover`, `services` e `http` em JSON/CSV, com resumo em
  stderr e stdout apenas com o documento.
- Regressão do banner: `scan --format json` mantém o banner fora do stdout.

Verificação manual em loopback:

| Cenário | Resultado observado |
|---|---|
| `main.py 127.0.0.1 -p 9 --format json` | banner em stderr; array JSON válido em stdout |
| `main.py 127.0.0.1 -p 9 --format csv` | cabeçalho e linha CSV; `null` vira célula vazia |
| `main.py discover 127.0.0.1 --ports 9 --format json` | host `up` com evidência `TCP/9 closed (RST)` |
| `main.py services 127.0.0.1 --ports 9 --format csv` | estado `unreachable` e evidência de RST em CSV |

## 5. Segurança

- Nenhuma dependência, `subprocess` ou execução dinâmica introduzidos.
- JSON/CSV são gerados a partir de campos já validados pelos modelos; não há
  concatenação de comandos.
- Células CSV com potencial de fórmula são prefixadas com `'`; JSON preserva o
  texto, e a diferença está documentada.
- Saída estruturada usa os mesmos dados já escapados/limitados na origem; o
  escape de terminal continua aplicado ao modo texto.
- Em modo estruturado, stdout fica livre de banner/resumos, reduzindo risco de
  um consumidor interpretar texto como documento.
- Nenhuma escrita no SQLite; os comandos continuam apenas lendo a rede.
- Limites existentes (timeout, concorrência, portas, hosts) não foram alterados.

## 6. Limitações

- Documento único ao final; sem streaming e sem schema versionado.
- CSV achata estruturas aninhadas; consumidores que precisam de tipos devem usar
  JSON.
- O apóstrofo de proteção do CSV é parte do valor exportado.
- Sem relatórios, fingerprinting de SO ou topologia.
- VAL-006 (política do `NETWORK_SCANNER_DB_PATH`) e merge dos ciclos 002–006
  continuam como decisões humanas pendentes.

## 7. Próximos passos

1. Revisão independente deste incremento (funcional e segurança).
2. Evoluir para análise de SO, relações de comunicação e topologia lógica.
3. Verificações de segurança e relatórios após consolidar a coleta.
4. Manter as decisões humanas pendentes (VAL-006 e merges).

## 8. Fechamento dos achados das revisões independentes (2026-12-01)

A validação independente (`VALIDATION_CYCLE_006.md`) aprovou o incremento com
300 testes OK e achados apenas de documentação (P3). A revisão de segurança
(`SECURITY_REVIEW_CYCLE_006.md`) aprovou com ressalvas (LOW SEC6-001, INFO
SEC6-002/003). Todas as ressalvas foram fechadas neste commit:

| Achado | Severidade | Correção | Teste de regressão |
|---|---|---|---|
| SEC6-001 — `discover` texto escapa `evidence` | LOW | `_safe_terminal_text(outcome.evidence)` nas duas linhas de impressão | `tests.test_hosts.DiscoveryFlowTests.test_evidence_is_escaped_in_discover_text_output` |
| SEC6-002 — scan verbose escapa `detail` | INFO | `_safe_terminal_text(result.detail)` na impressão verbosa | `tests.test_scanners.ScanFlowTests.test_verbose_detail_is_escaped_in_scan_text_output` |
| SEC6-003 — acúmulo em memória | INFO | Documentado como limitação conhecida (documento único, sem streaming) | verificação documental |
| VAL6-002 — README diz `text/json/csv` no `output.py` | P3 | Corrigido para `JSON e CSV` (texto não passa por `render_rows`) | documentação |
| VAL6-003 — tabela de `scan` omitia `--format` | P3 | Linha `--format` adicionada à tabela de argumentos do scan | documentação |

Resultado após as correções:

```
$ python3 -m unittest discover -s tests
Ran 302 tests in 6.457s

OK
```
