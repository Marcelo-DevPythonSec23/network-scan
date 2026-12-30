# Ciclo 009 — Evolução: avaliação de segurança passiva

**Base:** branch `evolution/cycle-008` (HEAD `1f74d2a`)
**Branch deste ciclo:** `evolution/cycle-009`
**Data:** 2026-12-01

## 1. Objetivo e mapeamento no AGENTS.md

O `AGENTS.md` §11 (Avaliação de segurança e vulnerabilidades) e §16 (Fase 2 —
Avaliação de segurança) pedem verificações técnicas de segurança baseadas em
evidências. O roadmap do README coloca como próximo item após o EVO-008:
verificações de segurança e relatórios.

Este ciclo entrega o comando `security`, que executa verificações passivas de
segurança sobre resultados de `scan`, `services`, `http` e `--os-fingerprint`.

| Origem | Item | Estado neste ciclo |
|---|---|---|
| §11 — Avaliação de segurança | Verificações de configurações inseguras, protocolos obsoletos, versões vulneráveis | `assessment/` com 5 verificações |
| §12 — Resultados e evidências | Identificador, alvo, evidência, confiança, limitações | Modelo `Finding` com todos os campos |
| §13 — Saída e relatórios | Text, JSON, CSV; separação stdout/stderr | Comando `security` com `--format` |
| §14 — Segurança do próprio scanner | Validação, timeouts, sem exploração destrutiva | Apenas observação passiva, sem exploits |
| §16 — Fase 2 | Verificações de configurações inseguras, protocolos obsoletos, TLS | Concluído (subconjunto inicial) |

Nenhuma mudança incompatível: o comando `security` é novo; os comandos
existentes mantêm o comportamento anterior. A `main` continua em `06e63aa`.

## 2. Decisões técnicas

1. **Apenas observação passiva.** Nenhuma verificação executa exploração,
   autenticação, força bruta ou alteração de estado do alvo. Apenas analisa
   resultados já coletados.
2. **Modelo de achado.** `assessment/finding.py` define `Finding` com:
   finding_id, target, port, protocol, check_id, title, description,
   severity, confidence, evidence, recommendation, timestamp, limitations.
3. **Verificações iniciais:**
   - `unencrypted-protocol`: porta aberta com FTP/Telnet/SMTP/HTTP/IMAP/POP3
   - `unidentified-open-port`: porta aberta sem serviço reconhecido
   - `non-standard-port`: serviço conhecido em porta não-padrão IANA
   - `https-cert-not-validated`: HTTPS observado sem validação de cadeia TLS
   - `old-ssh-version`: banner OpenSSH antigo (possível, não confirmado)
4. **Severidade e confiança.** Severidades: info/low/medium/high/critical.
   Confianças: confirmed/probable/possible/inconclusive. Nunca afirma
   vulnerabilidade confirmada sem evidência suficiente.
5. **Sem dependência nova.** Apenas stdlib.

## 3. Arquivos

| Arquivo | Tipo | Conteúdo |
|---|---|---|
| `assessment/__init__.py` | criado | Exportação de Finding, FindingSeverity, FindingConfidence, assess_security |
| `assessment/finding.py` | criado | Modelo de achado de segurança |
| `assessment/security.py` | criado | 5 verificações + assess_security orquestrador |
| `main.py` | modificado | Comando `security`, handler `_run_security`, dispatch |
| `CLI/parser.py` | modificado | Subcomando `security` com opções e `--format` |
| `tests/test_assessment.py` | criado | 22 testes de verificações e orquestrador |
| `README.md` | modificado | Estado atual, seção Avaliação de segurança, roadmap |

`docs/`, `AGENTS.md` e este relatório permanecem fora do commit.

## 4. Testes executados (resultado real)

```
$ python3 -m compileall -q CLI main.py tests topology models assessment discovery fingerprint knowledge network
compileall: OK

$ python3 -m unittest discover -s tests
Ran 361 tests in 7.059s

OK
```

Baseline do ciclo anterior: 339 testes. Foram adicionados 22 testes; nenhum
teste existente foi removido ou enfraquecido.

Cobertura nova:

- Verificações individuais: protocolo sem criptografia, porta não padrão,
  porta não identificada, HTTPS sem validação, SSH antigo.
- Casos negativos: porta fechada, serviço não desconhecido, HTTP (não HTTPS),
  HTTPS unreachable, versão moderna do SSH.
- Modelo Finding: validação de severidade/confiança, campos obrigatórios.
- assess_security: ordenação por severidade, múltiplos achados, sem achados.

Verificação manual em loopback:

| Cenário | Resultado observado |
|---|---|
| `security 127.0.0.1 --ports 23 --timeout 1` | 2 achados: unencrypted-protocol (medium), unidentified-open-port (low) |
| `security 127.0.0.1 --ports PORTA --timeout 2 -v` com banner SSH antigo | 1 achado: non-standard-port (info) |
| `security ... --format json\|csv` | JSON/CSV válido com todos os campos do finding |

## 5. Segurança

- Nenhuma exploração, autenticação, força bruta ou alteração de estado do alvo.
- Nenhuma dependência, `subprocess` ou execução dinâmica introduzidos.
- Não grava no SQLite; apenas leitura de modelos em memória.
- Severidade reflete impacto potencial, não certeza de exploração.
- Confiança limitada para evitar falsos positivos.
- Separação stdout/stderr preservada.

## 6. Limitações

- Verificações são baseadas em banners e estados de porta; podem produzir
  falsos positivos (banner forçado) ou falsos negativos (serviço sem banner).
- `old-ssh-version` é um indício, não confirmação (banner pode ser forçado).
- Não testa se a criptografia é realmente negociada após o banner.
- Não faz varredura de vulnerabilidades conhecidas (CVE) — está na Fase 5.
- VAL-006 (confinamento de `NETWORK_SCANNER_DB_PATH`) e merge dos ciclos
  002–009 continuam como decisões humanas pendentes.

## 7. Próximos passos

1. Revisão independente deste incremento (funcional e segurança).
2. Fase 3 — Sistema de scripts/plugins (inspirado em NSE).
3. Fase 4 — Captura e análise de tráfego (PCAP/PCAPNG).
4. Fase 5 — Avaliação avançada de vulnerabilidades (CVE, verificações especializadas).
5. Manter decisões humanas pendentes (VAL-006 e merges).
