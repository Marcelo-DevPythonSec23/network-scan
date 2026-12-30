# Ciclo 012 — Evolução: avaliação avançada de vulnerabilidades

**Base:** branch `evolution/cycle-011` (HEAD `b1d5adb`)
**Branch deste ciclo:** `evolution/cycle-012`
**Data:** 2026-12-01

## 1. Objetivo e mapeamento no AGENTS.md

O `AGENTS.md` §11 (Avaliação de segurança e vulnerabilidades) e §16 (Fase 5 —
Avaliação avançada) pedem verificações de vulnerabilidades conhecidas,
protocolos obsoletos, versões vulneráveis e interfaces expostas. O roadmap do
README coloca como próximo item após o EVO-011: avaliação avançada de
vulnerabilidades.

Este ciclo entrega o módulo `vuln/` com verificações de vulnerabilidade e o
comando CLI `vuln`.

| Origem | Item | Estado neste ciclo |
|---|---|---|
| §11 — Avaliação de segurança | Verificações de vulnerabilidades, protocolos obsoletos, versões | `vuln/` com 5 verificações |
| §12 — Resultados e evidências | Identificador, CVE, alvo, evidência, confiança | Modelo `Vulnerability` com todos os campos |
| §13 — Saída e relatórios | Text, JSON, CSV; separação stdout/stderr | Comando `vuln` com `--format` |
| §14 — Segurança do scanner | Sem exploração destrutiva | Apenas observação passiva, sem exploits |
| §16 — Fase 5 | Verificações de vulnerabilidades conhecidas, CVE | Concluído (subconjunto inicial) |

Nenhuma mudança incompatível: o comando `vuln` é novo; os comandos
existentes mantêm o comportamento anterior. A `main` continua em `06e63aa`.

## 2. Decisões técnicas

1. **Apenas observação passiva.** Nenhuma verificação executa exploração,
   autenticação, força bruta ou validação ativa de exploração.
2. **Modelo de vulnerabilidade.** `vuln/vulnerability.py` define
   `Vulnerability` com: vuln_id, cve_id, target, port, protocol, title,
   description, severity, confidence, evidence, recommendation, references,
   timestamp.
3. **Verificações iniciais:**
   - `VULN-OLD-SSH`: OpenSSH desatualizado baseado em banner
   - `VULN-OBSOLETE-TLS`: SSLv2/SSLv3/TLS 1.0/TLS 1.1 em uso
   - `VULN-ADMIN-EXPOSED`: interface de administração exposta (portas admin)
   - `VULN-HTTPS-NO-CERT`: HTTPS sem validação de cadeia TLS
   - `VULN-VERSION-DISCLOSE`: divulgação de versão em banner
4. **Severidade e confiança.** Severidades: info/low/medium/high/critical.
   Confianças: confirmed/probable/possible/inconclusive. Nunca afirma
   vulnerabilidade confirmada sem evidência de validação ativa.
5. **Sem dependência nova.** Apenas stdlib.

## 3. Arquivos

| Arquivo | Tipo | Conteúdo |
|---|---|---|
| `vuln/__init__.py` | criado | Exportação de Vulnerability, VulnSeverity, VulnConfidence, assess_vulnerabilities |
| `vuln/vulnerability.py` | criado | Modelo de vulnerabilidade |
| `vuln/checks.py` | criado | 5 verificações + assess_vulnerabilities orquestrador |
| `main.py` | modificado | Comando `vuln`, handler `_run_vuln`, dispatch |
| `CLI/parser.py` | modificado | Subcomando `vuln` com opções e `--format` |
| `tests/test_vuln.py` | criado | 21 testes de verificações e orquestrador |
| `README.md` | modificado | Estado atual, seção Avaliação de vulnerabilidades, roadmap |

`docs/`, `AGENTS.md` e este relatório permanecem fora do commit.

## 4. Testes executados (resultado real)

```
$ python3 -m compileall -q CLI main.py tests topology models assessment plugins traffic vuln discovery fingerprint knowledge network examples/
compileall: OK

$ python3 -m unittest discover -s tests
Ran 420 tests in 7.594s

OK
```

Baseline do ciclo anterior: 399 testes. Foram adicionados 21 testes; nenhum
teste existente foi removido ou enfraquecido.

Cobertura nova:

- Verificações individuais: OpenSSH desatualizado, TLS obsoleto, interface
  admin exposta, HTTPS sem validação, divulgação de versão.
- Casos negativos: porta fechada, versão moderna, HTTP (não HTTPS), sem
  serviço, sem número de versão.
- Modelo Vulnerability: validação de severidade/confiança, campos obrigatórios,
  referências.
- assess_vulnerabilities: ordenação por severidade, múltiplas vulnerabilidades,
  sem vulnerabilidades.

Verificação manual em loopback:

| Cenário | Resultado observado |
|---|---|
| `vuln 127.0.0.1 --ports PORTA --timeout 2 -v` com banner SSH antigo | 1 achado: VULN-VERSION-DISCLOSE (low) |
| `vuln ... --format json\|csv` | JSON/CSV válido com todos os campos |

## 5. Segurança

- Nenhuma exploração, autenticação, força bruta ou validação ativa.
- Nenhuma dependência, `subprocess` ou execução dinâmica introduzidos.
- Não grava no SQLite; apenas leitura de modelos em memória.
- Severidade reflete impacto potencial, não certeza de exploração.
- Confiança limitada para evitar falsos positivos.
- Separação stdout/stderr preservada.

## 6. Limitações

- Verificações baseadas em banners e estados de porta; podem produzir falsos
  positivos (banner forçado) ou falsos negativos (serviço sem banner).
- `VULN-OLD-SSH` é um indício, não confirmação (banner pode ser forçado).
- Não faz varredura de CVE específico nem validação ativa de exploração.
- Não detecta configurações TLS além da versão (ciphers fracos, etc. não são
  verificados nesta versão).
- VAL-006 (confinamento de `NETWORK_SCANNER_DB_PATH`) e merge dos ciclos
  002–012 continuam como decisões humanas pendentes.

## 7. Próximos passos

1. Revisão independente deste incremento (funcional e segurança).
2. Fase 6 — Inteligência e relatórios técnicos.
3. Versionar o schema da saída estruturada quando houver consumidores estáveis.
4. Manter decisões humanas pendentes (VAL-006 e merges).
