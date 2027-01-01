# Ciclo 005 — Evolução: observações HTTP/HTTPS

**Base:** branch `evolution/cycle-004` (HEAD `9945498`)
**Branch deste ciclo:** `evolution/cycle-005`
**Data:** 2026-12-01

## 1. Objetivo e mapeamento no AGENTS.md

O roadmap do README (item 1 após o EVO-004) e o `AGENTS.md` §6.3/§6.4/§8 pedem
análise de HTTP/HTTPS dentro dos limites técnicos e identificação com evidências
e limitações. Este ciclo entrega o comando `http`, que envia uma requisição
`HEAD`, lê apenas o cabeçalho da resposta e reporta o que foi observado.

| Origem | Item | Estado neste ciclo |
|---|---|---|
| §6.3 — análise de tráfego | Análise HTTP/HTTPS dentro dos limites possíveis | Cabeçalho de resposta observado, sem corpo |
| §6.4 — fingerprinting | Evidências e limitações em toda identificação | `HttpEvidence` + limitações por resultado |
| §8.2 — regras de evidência | Método, observação, confiança e limitações | Requisição, resposta e TLS descritos como observação |
| README roadmap #1 | Observações HTTP/HTTPS em módulo próprio | Concluído (HEAD, sem redirect/body) |

Nenhuma mudança incompatível: `scan`, `discover`, `services`, `profiles`,
`knowledge` e comunicação mantêm o comportamento anterior. A `main` continua em
`06e63aa`.

## 2. Decisões técnicas

1. **Uma única requisição `HEAD`.** O probe pede só o cabeçalho e encerra; não lê
   corpo e não segue redirecionamentos. Um `301`/`302` é reportado como
   observado, sem buscar `Location`.
2. **Esquema explícito.** `--scheme http|https` decide o protocolo falado; a
   porta nunca é usada como prova de HTTP ou HTTPS. O default de porta segue o
   esquema apenas como conveniência (`80` para `http`, `443` para `https`).
3. **TLS sem validação de cadeia.** O handshake usa `CERT_NONE` e
   `check_hostname=False` porque o objetivo é observar parâmetros, não autenticar
   o par. O resultado registra versão, cifra e impressão SHA-256 e declara
   explicitamente que a cadeia não foi validada.
4. **SNI por hostname.** Um alvo hostname é usado como SNI e `Host`; um literal
   IPv4 não vira SNI (evita envio inválido) e o `Host` fica com o próprio IP.
5. **Estados honestos.** `observed` exige linha de status válida; `unreachable`
   cobre recusa/timeout de conexão e não carrega status; `error` cobre falha de
   TLS, ausência de resposta ou payload que não é HTTP. Nenhum estado afirma que
   "não há serviço".
6. **Limites operacionais.** Leitura limitada a 64 KiB, 64 cabeçalhos, path de
   2048 caracteres ASCII imprimíveis sem espaços, timeout máximo de 30 s e até
   32 portas. EMFILE/ENFILE continuam re-levantados como condição local.
7. **Saída não confiável é escapada.** Status, cabeçalhos e evidências passam por
   `_safe_terminal_text` antes da impressão (SEC3-001).
8. **Sem dependência nova.** Somente `ssl`, `socket`, `hashlib` e `ipaddress` da
   biblioteca padrão.

## 3. Arquivos

| Arquivo | Tipo | Conteúdo |
|---|---|---|
| `fingerprint/http.py` | criado | `HttpEvidence`, `TlsObservation`, `HttpObservation`, `parse_response_head`, `validate_path`, `observe_http` |
| `CLI/parser.py` | modificado | subcomando `http`, `_http_timeout`, validação de esquema/porta/path |
| `main.py` | modificado | `_run_http`, `_print_http_summary`, dispatch e escape na saída |
| `tests/test_http.py` | criado | 33 testes de parser, parsing, TLS, loopback e fluxo CLI |
| `README.md` | modificado | estado atual, seção HTTP/HTTPS, arquitetura, limitações, testes, roadmap |

`docs/`, `AGENTS.md` e este relatório permanecem fora do commit.

## 4. Testes executados (resultado real)

```
$ python3 -m compileall -q CLI fingerprint main.py
compileall: OK

$ python3 -m unittest discover -s tests
Ran 269 tests in 5.791s

OK
```

Baseline do ciclo anterior: 236 testes. Foram adicionados 33 testes; nenhum
teste existente foi removido ou enfraquecido.

Cobertura nova:

- Parser: defaults, opções explícitas, esquema inválido, portas inválidas, teto
  de timeout, concorrência, IPv6/URL.
- Parsing: status/reason, HTTP/1.0 sem reason, payload não-HTTP, limite de
  cabeçalhos, linhas sem `:`.
- Path: aceita caminho imprimível; rejeita espaço, CR/LF, excesso de tamanho.
- Modelo: `observed` exige status/evidência; `unreachable` não carrega status;
  HTTP sem TLS; fingerprint SHA-256 válido.
- TLS: `CERT_NONE`/`check_hostname=False`, SNI por hostname, IP sem SNI.
- Loopback: resposta real, redirecionamento não seguido, payload não-HTTP.
- Falhas: recusa, timeout, path inválido sem conectar, EMFILE/ENFILE, HTTPS com
  socket simulado e limitação de certificado.
- Leitura: para no fim do cabeçalho e respeita o limite.
- Fluxo CLI: status/resumo, `-v` com cabeçalhos/TLS/limitações, porta default por
  esquema, escape de ESC, EMFILE e falha de resolução.

Verificação manual em loopback:

| Cenário | Resultado observado |
|---|---|
| `http.Server` local, `HEAD /` | `HTTP/<porta>: 200 OK`; cabeçalhos e limitações com `-v`; resumo em stderr |

## 5. Segurança

- Nenhuma dependência, `subprocess` ou execução dinâmica introduzidos.
- Requisição montada com path/host validados; CR/LF e caracteres de controle
  recusados antes de qualquer conexão.
- Resposta lida apenas até o fim do cabeçalho; corpo descartado e leitura
  limitada a 64 KiB.
- Timeout máximo de 30 s, concorrência 1–128 e até 32 portas.
- TLS explicitamente sem validação de cadeia, documentado como limitação.
- Saída de servidor (status, cabeçalhos, TLS) escapada antes da impressão.
- Nenhuma escrita no SQLite; o comando só lê a rede.

## 6. Limitações

- Sem corpo, sem redirecionamento, sem autenticação de certificado.
- `error`/`unreachable` não provam ausência de serviço HTTP.
- Não faz análise de conteúdo, cabeçalhos de segurança ou versão do servidor.
- A política do `NETWORK_SCANNER_DB_PATH` (VAL-006) continua como decisão humana
  pendente.
- Merge dos ciclos 002–005 para `main` continua aguardando decisão humana.

## 7. Próximos passos

1. Revisão independente deste incremento (funcional e segurança).
2. Saída estruturada (JSON/CSV) para automação e relatórios.
3. Evoluir para análise de SO, relações de comunicação e topologia lógica.
4. Manter a decisão humana sobre `NETWORK_SCANNER_DB_PATH` (VAL-006).

## 8. Correções pós-revisão (2026-12-01)

A validação independente (`VALIDATION_CYCLE_005.md`) aprovou o incremento sem
achados. A revisão de segurança (`SECURITY_REVIEW_CYCLE_005.md`) aprovou com
ressalvas de clareza, agora fechadas:

| Achado | Correção | Teste de regressão |
|---|---|---|
| SEC5-001 — limitação de certificado só aparecia com `-v` | Respostas HTTPS `observed` trazem `[cert not validated]` na linha principal, mesmo sem `-v` | `test_observed_https_marks_the_certificate_as_unvalidated_without_verbose` |
| SEC5-002 — concorrência × timeout pode esgotar descritores | README documenta a multiplicação e recomenda reduzir ambos; EMFILE continua reportado como condição local | verificação documental |
| SEC5-003 — linha TLS sem qualificador | Linha verbosa agora é `tls (observed, not validated): ...` | `test_https_verbose_shows_headers_tls_and_limitations` |

Resultado após as correções:

```
$ python3 -m unittest discover -s tests
Ran 270 tests in 6.337s

OK
```
