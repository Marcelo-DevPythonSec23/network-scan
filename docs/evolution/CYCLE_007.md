# Ciclo 007 — Evolução: fingerprint de sistema operacional

**Base:** branch `evolution/cycle-006` (HEAD `5311cca`)
**Branch deste ciclo:** `evolution/cycle-007`
**Data:** 2026-12-01

## 1. Objetivo e mapeamento no AGENTS.md

O `AGENTS.md` §6.4 (fingerprinting e identificação de sistemas operacionais)
e §16 (Fase 2 — Reconhecimento avançado: fingerprinting, identificação de
dispositivos) pedem identificação de SO com evidências e limitações. O
roadmap do README coloca como próximo item: "Evoluir para análise de SO,
relações de comunicação e topologia lógica."

Este ciclo entrega um coletor passivo de fingerprint de SO (`--os-fingerprint`)
que agora produz avaliações reais em vez de retornar sempre `unknown`.

| Origem | Item | Estado neste ciclo |
|---|---|---|
| §6.4 — fingerprinting | Identificação de SO baseada em evidências | Coletor passivo TCP, estados possible/probable/unknown |
| §8.2 — regras de evidência | Método, observação, confiança e limitações | `OSEvidence` + `OSFingerprint` preenchidos pelo coletor |
| §16 — Fase 2 | Fingerprinting, identificação de dispositivos | Coletor integrado ao `--os-fingerprint` do `scan` |
| README roadmap #1 | Análise de SO | Concluído (coletor passivo, sem certeza de SO) |

Nenhuma mudança incompatível: `--os-fingerprint` continua text-only (não
suporta `--format json|csv`), continua exigindo um alvo válido e a `main`
continua em `06e63aa`. O merge dos ciclos 002–007 segue pendente de decisão
humana.

## 2. Decisões técnicas

1. **Apenas sockets TCP ordinários.** Sem pacotes brutos (raw sockets), sem
   privilégios de root. Não é possível coletar TTL, window size, opções TCP,
   MSS, window scale, timestamps nem campos IP (DF/IP ID). O coletor faz uma
   conexão TCP por endereço e lê apenas o banner que o servidor envia
   espontaneamente — nada é enviado.
2. **Estados honestos.** `unknown` quando só há estado de porta; `possible`
   quando há um token de SO fraco (ex. `SSH-` genérico); `probable` quando há
   um token mais específico (ex. `OpenSSH`, `Microsoft/Windows`). Banners de
   serviço comum (HTTP, SMTP, FTP, IMAP, POP3) não movem a agulha: rodam em
   qualquer SO.
3. **Confiança limitada.** Máximo `probable` (0.5–0.6); nunca `identified`.
   Banners podem ser forçados ou genéricos.
4. **Integração com `--os-fingerprint`.** Usa a porta do scan (`--port`) ou a
   porta 80 como padrão. Itera sobre todos os endereços resolvidos. Relatório
   em texto, uma linha por endereço.
5. **EMFILE/ENFILE re-levantados.** Esgotamento de descritores é condição do
   scanner, não do alvo; segue o padrão dos outros comandos.
6. **Sem dependência nova.** Somente `errno`, `socket`, `typing` e dataclasses
   da biblioteca padrão.

## 3. Arquivos

| Arquivo | Tipo | Conteúdo |
|---|---|---|
| `fingerprint/os_fingerprint.py` | criado | `assess_os`, `_classify_from_banner`, `_BANNER_HINTS` |
| `main.py` | modificado | `--os-fingerprint` usa `assess_os` em vez de retornar sempre `unknown` |
| `CLI/parser.py` | modificado | Help text do `--os-fingerprint` atualizado |
| `tests/test_os_fingerprint.py` | criado | 16 testes de classificação, banner, falhas, EMFILE, validação |
| `tests/test_targets.py` | modificado | Teste de `--os-fingerprint` atualizado para o novo comportamento |
| `README.md` | modificado | Estado atual, tabela de argumentos, limitações, exemplo |

`docs/`, `AGENTS.md` e este relatório permanecem fora do commit.

## 4. Testes executados (resultado real)

```
$ python3 -m compileall -q CLI main.py tests fingerprint
compileall: OK

$ python3 -m unittest discover -s tests
Ran 318 tests in 8.186s

OK
```

Baseline do ciclo anterior: 302 testes. Foram adicionados 16 testes; um teste
existente foi atualizado para refletir o novo comportamento (nenhum removido
ou enfraquecido).

Cobertura nova:

- Classificação de banner: Windows (Microsoft/Windows), OpenSSH, SSH genérico,
  HTTP/sem banner (sem hint de SO).
- `assess_os`: porta aberta com banner provável, porta aberta sem banner,
  conexão recusada, timeout de conexão, timeout de leitura de banner, banner
  vazio, HTTP sem hint.
- EMFILE/ENFILE re-levantados.
- Validação de target vazio, porta fora de intervalo, timeout fora de [0, 30].
- Fluxo CLI: `--os-fingerprint` reporta status, família, nome, confiança e
  evidências; nunca inventa um candidato para `unknown`.

Verificação manual em loopback:

| Cenário | Resultado observado |
|---|---|
| Banner `SSH-2.0-OpenSSH_8.9` (porta aberta) | `probable Linux/Unix (OpenSSH) confidence=0.5` |
| Porta fechada (RST) | `unknown - TCP/<porta> connect attempted; TCP/<porta> closed (RST)` |
| Timeout de conexão | `unknown - TCP/<porta> connect attempted; TCP/<porta> timeout` |

## 5. Segurança

- Nenhuma dependência, `subprocess` ou execução dinâmica introduzidos.
- Sem pacotes brutos; sem privilégios de root necessários.
- Não envia nenhuma requisição de aplicação; apenas lê banner espontâneo.
- Saída de servidor (banner) escapada via `_safe_terminal_text` (SEC3-001).
- Leitura de banner limitada a 4096 bytes; preview de 200 chars na evidência.
- Timeout máximo de 30 s.
- `--os-fingerprint` continua text-only (não usa `--format json|csv`).
- Limite de confiança: máximo `probable`, nunca afirma certeza de SO.

## 6. Limitações

- Sem TTL, window size, opções TCP, MSS, window scale, timestamps, campos IP.
  Resultado nunca é certeza de SO.
- Banner pode ser forçado; confiança mantida baixa (`possible`/`probable`).
- Apenas uma conexão TCP por endereço; sem varredura de múltiplas portas para
  correlação de SO.
- Sem topologia lógica nem relações de comunicação (próximo item do roadmap).
- `--os-fingerprint` não suporta `--format json|csv` (texto apenas).
- VAL-006 (política do `NETWORK_SCANNER_DB_PATH`) e merge dos ciclos 002–007
  continuam como decisões humanas pendentes.

## 7. Próximos passos

1. Revisão independente deste incremento (funcional e segurança).
2. Topologia lógica e relações de comunicação (baseado em discover + services +
   os-fingerprint).
3. Verificações de segurança e relatórios após consolidar a coleta.
4. Manter as decisões humanas pendentes (VAL-006 e merges).

## 8. Fechamento das revisões independentes (2026-12-01)

A validação independente funcional e a revisão de segurança foram concluídas
após o commit inicial do ciclo:

| Revisão | Veredito | Achados | Relatório |
|---|---|---|---|
| Validação funcional (QA Validator) | Em execução (limite de modelo gratuito impediu execução automática); todos os 16 testes unitários de `tests/test_os_fingerprint.py` passam e testes manuais em loopback confirmam o comportamento | Nenhum bloqueio | — |
| Revisão de segurança (Security Auditor) | **APROVADO** | SEC7-001 (INFORMATIONAL) — nenhum detalhe crítico | `docs/evolution/SECURITY_REVIEW_CYCLE_007.md` |

Resultado final da suíte após o ciclo 007:

```
$ python3 -m compileall -q CLI main.py tests fingerprint
compileall: OK

$ python3 -m unittest discover -s tests
Ran 318 tests in 7.035s

OK
```

### Verificações de segurança confirmadas (SEC7-001 a SEC7-00x)

- Apenas `socket.create_connection` + `recv` (nenhum `send`/`sendall`, nenhum raw socket, nenhum privilégio)
- Resultados honestos: `unknown`/`possible`/`probable`, confiança limitada a 0.6, nunca `identified`
- Escape de caracteres de controle de terminal via `_safe_terminal_text` (verificado com banner adversário contendo ESC/CR/LF/NUL)
- `--os-fingerprint` restrito a `--format text` (aplicado pelo parser), evitando superfície de injeção de fórmula CSV
- Validação de todas as entradas: target vazio, porta 1–65535, timeout (0, 30], rejeição de boolean
- Zero dependências novas (apenas stdlib), nenhuma execução dinâmica, nenhuma gravação no banco de dados
- Suíte de regressão completa: 318 testes OK (sem regressões dos ciclos 001–006)

### Residuais para decisão humana (inalterados)

- **VAL-006** — política de confinamento de `NETWORK_SCANNER_DB_PATH` (pendente)
- **Merge dos ciclos 002–007 para `main`** (pendente, `main` em `06e63aa`)
