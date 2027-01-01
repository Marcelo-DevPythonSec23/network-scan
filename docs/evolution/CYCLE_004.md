# Ciclo 004 — Evolução: identificação de serviços por banner passivo

**Base:** branch `evolution/cycle-003` (HEAD `e5d6d2f`)
**Branch deste ciclo:** `evolution/cycle-004`
**Data:** 2026-12-01

## 1. Objetivo e mapeamento no AGENTS.md

O roadmap do README (item 1) e o `AGENTS.md` §6.4/§8/§16 pedem identificação de
serviços com evidências e limitações, sem tratar uma identificação provável como
certeza. Este ciclo entrega o comando `services`, que observa o banner inicial
de portas TCP e reporta um candidato com evidência e confiança.

| Origem | Item | Estado neste ciclo |
|---|---|---|
| §6.4 — fingerprinting e identificação de serviços | Identificação progressiva com evidências e limitações | Banner passivo TCP implementado |
| §8.2 — regras de evidência | Método, observação, confiança e limitações por resultado | `ServiceEvidence` + `ServiceIdentification` |
| §9 — banco e conhecimento local | Atribuição IANA não é prova de serviço ativo | Número de porta não é usado como prova |
| README roadmap #1 | Identificação de serviços com evidências e confiança | Concluído (banner passivo) |

Nenhuma mudança incompatível: scan, `discover`, `profiles`, `knowledge` e
comunicação mantêm o comportamento anterior. A `main` continua em `06e63aa`.

## 2. Decisões técnicas

1. **Somente banner passivo neste ciclo.** O probe conecta, lê os primeiros
   bytes e encerra; não envia requisição de aplicação. Isso cobre SSH, SMTP,
   FTP, IMAP, POP3, VNC, AMQP, MySQL e TLS, mas não HTTP/HTTPS. Protocolos que
   esperam o cliente falar primeiro aparecem como `unidentified`.
2. **Número de porta não é evidência.** O comando não consulta a atribuição
   IANA para "adivinhar" o serviço. Um registro de porta é uma atribuição, não
   prova do que está escutando (AGENTS.md §9); o número da porta só escolhe
   onde conectar.
3. **Três estados explícitos.** `identified` exige serviço, confiança e ao menos
   uma evidência; `unidentified` e `unreachable` não podem carregar serviço ou
   confiança, evitando que "não identificado" seja lido como identificação
   fraca.
4. **Confiança em dois níveis.** `high` para marcadores específicos de protocolo
   (SSH, TLS, RFB, AMQP); `medium` para saudações características (SMTP, FTP,
   IMAP, POP3, MySQL). Uma hipótese nunca é apresentada como certeza.
5. **Leitura limitada e timeout com teto.** O banner é limitado a 4096 bytes e o
   `--timeout` a 30 segundos, evitando holds prolongados de socket.
6. **Saída não confiável é escapada.** Banners vêm do alvo; caracteres de
   controle são escapados antes da impressão, reaproveitando
   `_safe_terminal_text` (SEC3-001).
7. **Nenhuma dependência nova e nenhuma mudança na política do
   `NETWORK_SCANNER_DB_PATH`.** A decisão humana VAL-006 continua pendente.

## 3. Arquivos

| Arquivo | Tipo | Conteúdo |
|---|---|---|
| `fingerprint/service.py` | criado | `ServiceEvidence`, `ServiceIdentification`, `grab_banner`, `identify_service`, regras de banner |
| `CLI/parser.py` | modificado | Subcomando `services`, `_service_timeout`, defaults e validação |
| `main.py` | modificado | `_run_services`, `_print_service_summary`, dispatch e escape de evidência |
| `tests/test_services.py` | criado | 27 testes de parser, classificação, modelo, loopback e fluxo CLI |
| `README.md` | modificado | Estado atual, seção `services`, arquitetura, limitações, testes e roadmap |

`docs/`, `AGENTS.md` e este relatório permanecem fora do commit.

## 4. Testes executados (resultado real)

```
$ python3 -m compileall -q CLI discovery fingerprint knowledge network tests main.py
compileall: OK

$ python3 -m unittest discover -s tests
Ran 233 tests in 4.877s

OK
```

Baseline do ciclo anterior: 206 testes. Foram adicionados 27 testes; nenhum
teste existente foi removido ou enfraquecido.

Cobertura nova:

- Parser: defaults, opções explícitas, deduplicação de portas, teto de timeout,
  alvos/portas/concorrência inválidos.
- Classificação: SSH, TLS, SMTP, FTP, IMAP, POP3, VNC, AMQP, MySQL; banner
  desconhecido, banner vazio, recusa de conexão, timeout e EMFILE.
- Modelo: consistência entre estado, serviço, confiança e evidência.
- Loopback: leitura real de banner, limite de bytes e peer silencioso.
- Fluxo CLI: ordem determinística, resumo em stderr, `-v` com limitações,
  escape de ESC e falha de resolução.

Verificações manuais com execução real em loopback:

| Cenário | Resultado observado |
|---|---|
| Servidor envia `SSH-2.0-OpenSSH_Test\r\n` | `ssh (high confidence)`; evidência com o banner |
| Servidor envia `220 mail.test ESMTP\r\n` | `smtp (medium confidence)` |
| Servidor envia `HELLO unknown\r\n` | `unidentified`; banner não reconhecido |
| Servidor aceita e fica silencioso | `unidentified`; nenhum banner no timeout |

## 5. Segurança

- Nenhuma dependência, `subprocess` ou execução dinâmica introduzidos.
- Banner é dado não confiável: limitado, decodificado sem falhar e escapado na
  saída.
- `--timeout` tem teto de 30 s; o número de portas é limitado a 32 e a
  concorrência a 128.
- EMFILE/ENFILE continuam re-levantados para não mascarar condição local como
  estado do alvo.
- Nenhuma requisição de aplicação é enviada; o probe é somente leitura.

## 6. Limitações

- Somente TCP e somente banner passivo; HTTP/HTTPS e outros protocolos que
  exigem requisição não são identificados.
- Não há versão de serviço estruturada nem correlação com o registro IANA.
- Um banner reconhecido é uma hipótese (`high`/`medium`), não uma certeza.
- `unidentified` não prova que a porta esteja inativa.
- A política do `NETWORK_SCANNER_DB_PATH` (VAL-006) continua como decisão humana
  pendente.

## 7. Próximos passos

1. Revisão independente deste incremento (funcional e segurança).
2. Observações HTTP/HTTPS em módulo próprio (roadmap #1).
3. Saída estruturada (JSON/CSV) antes de relatórios.
4. Manter a decisão humana sobre `NETWORK_SCANNER_DB_PATH` (VAL-006).

## 8. Correções pós-validação (2026-12-01)

A validação independente (`VALIDATION_CYCLE_004.md`) aprovou o incremento com
quatro ressalvas P3. Todas foram corrigidas neste mesmo ciclo.

| Achado | Correção | Teste de regressão |
|---|---|---|
| VAL4-001 — `-v` descrito como "evidência e limitações", mas a evidência é sempre exibida | Ajuda do parser e README dizem que `-v` acrescenta as limitações | verificação documental |
| VAL4-002 — preview = primeira linha + 120 caracteres não documentado | README documenta o preview, o limite de 4096 bytes e o escape de controle | verificação documental |
| VAL4-003 — peer que fecha logo era rotulado como se tivesse expirado o timeout | `BannerTimeout` distingue conexão silenciosa (read timeout) de peer que fecha; mensagens separadas | `test_peer_close_is_reported_separately_from_a_read_timeout`, `test_read_timeout_after_connect_stays_unidentified`, `test_grab_banner_returns_empty_when_the_peer_closes`, `test_grab_banner_raises_banner_timeout_for_a_silent_peer` |
| VAL4-004 — modelo aceitava confiança `low` sem nenhuma regra emitir esse nível | `ServiceConfidence` restrito a `high`/`medium` | `test_confidence_low_is_rejected_by_the_model` |

Resultado após as correções:

```
$ python3 -m unittest discover -s tests
Ran 236 tests in 5.096s

OK
```
