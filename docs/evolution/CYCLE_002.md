# Ciclo 002 — Evolução: descoberta de hosts IPv4

**Base:** branch `audit/fix-cycle-001` (HEAD `229c111`), resultado do Ciclo 001
**Branch deste ciclo:** `evolution/cycle-002`
**Data:** 2026-12-01

## 1. Objetivo e mapeamento no AGENTS.md

O Ciclo 001 encerrou a auditoria com veredito **APROVADO COM RESSALVAS**. Este
ciclo inicia a evolução funcional prevista no `AGENTS.md` §16, priorizando
dependências técnicas e valor funcional:

| Origem | Item | Estado neste ciclo |
|---|---|---|
| §16 Fase 1 | Consolidar o núcleo | `__init__.py` adicionados a `CLI/`, `discovery/` e `fingerprint/` (dívida QA-006 do Ciclo 001) |
| §6.1 / §16 Fase 2 | Descoberta de hosts IPv4 | Implementada como comando `discover` (alcançabilidade por TCP) |
| §16 Fase 1 (roadmap README #1) | Interface de administração de perfis | Não iniciado — próximo incremento |

Não houve mudança de arquitetura, remoção de funcionalidade, nova dependência ou
alteração de comportamento incompatível. A `main` permanece intacta.

## 2. Decisões técnicas

1. **Sinal de alcançabilidade = TCP connect, sem privilégios.** Uma conexão
   aceita (`open`) ou recusada (`closed (RST)`) prova que o host respondeu. Isso
   reutiliza a API de sockets já usada pelos probes e funciona sem root. ICMP,
   ARP e SYN scan exigiriam sockets crus/privilégios e ficam para uma fase
   posterior com justificativa própria.
2. **Silêncio não é "host desligado".** Se todas as portas ficam sem resposta, o
   resultado é `unresponsive`, com a evidência observada. A distinção entre host
   inativo e firewall que descarta os probes não é inventada (§8.2).
3. **Limites explícitos.** Até 1024 endereços por execução (rede/broadcast
   excluídos quando aplicável) e até 32 portas de sinal. Blocos maiores são
   rejeitados com erro de configuração (exit 2), evitando varreduras acidentais.
4. **Determinismo e concorrência.** A ordem de saída segue a ordem dos endereços
   no bloco. Um executor ordenado comum (`_run_ordered_jobs`) é compartilhado
   com o scan de portas, eliminando a duplicação que existiria em um segundo
   laço de `ThreadPoolExecutor`.
5. **EMFILE/ENFILE continua sendo condição do scanner.** O discovery re-lança a
   exaustão de descritores, que chega à mensagem acionável já existente
   (`reduce --concurrency` / `ulimit -n`) em vez de virar `unresponsive`.
6. **Sem saída estruturada ainda.** O comando escreve resultados legíveis em
   stdout e o resumo em stderr; JSON/CSV continua no roadmap (§11).

## 3. Arquivos

| Arquivo | Tipo | Conteúdo |
|---|---|---|
| `discovery/hosts.py` | criado | `HostResult`, `expand_target`, `discover_host`, limites e sinal TCP |
| `CLI/__init__.py`, `discovery/__init__.py`, `fingerprint/__init__.py` | criados | Pacotes explícitos (QA-006) |
| `CLI/parser.py` | modificado | Subcomando `discover`, `_port_list`, `_discovery_target`, despacho |
| `main.py` | modificado | Executor ordenado comum, `_run_host_jobs`, `_run_discovery`, despacho |
| `tests/test_hosts.py` | criado | 32 testes de parser, expansão, classificação, fluxo e loopback |
| `tests/test_targets.py` | modificado | Teste do executor adaptado ao contrato interno comum (mesmas garantias) |
| `README.md` | modificado | Estado atual, uso, arquitetura, limitações, testes e roadmap |

`docs/audit/`, `AGENTS.md` e este relatório permanecem fora do commit, como
registros locais do processo (mesma convenção do Ciclo 001).

## 4. Testes executados (resultado real)

```
$ python3 -m compileall -q CLI discovery fingerprint knowledge network tests main.py
compileall: OK

$ python3 -m unittest discover -s tests
Ran 176 tests in 3.336s
OK
```

Baseline anterior: 144 testes. Foram adicionados 32 testes; nenhum teste foi
removido ou enfraquecido. O único teste ajustado (`test_probe_jobs_limit_workers_and_pass_timeout`)
continua verificando limite de workers, encaminhamento do timeout e ordem.

Verificações manuais com execução real:

| Comando | Resultado observado |
|---|---|
| `python3 main.py discover --help` | Ajuda do subcomando, sem banner |
| `python3 main.py discover 127.0.0.1 --ports 9 --timeout 1` | `127.0.0.1 up (TCP/9 closed (RST))`; exit 0; resumo em stderr |
| listener TCP efêmero em loopback + `discover --ports <porta>` | `127.0.0.1 up (TCP/<porta> open)` |
| `python3 main.py discover 127.0.0.0/30 --ports 9 -v` | `127.0.0.1` e `127.0.0.2` up; `2 host(s) up out of 2 scanned` |
| `python3 main.py discover 192.0.2.1 --ports 9 --timeout 0.2 -v` | `unresponsive (... timeout)`; exit 0 (TEST-NET-1, descarte) |
| `python3 main.py discover 10.0.0.0/8 --ports 80` | erro `contains 16777214 hosts; the discovery limit is 1024`; exit 2 |
| `python3 main.py discover localhost --ports 9` | resolve para `127.0.0.1` e reporta up |

## 5. Segurança

- Nenhum socket cru, `subprocess`, shell ou escrita de arquivo foi introduzido.
- Entradas validadas: CIDR IPv4, hostname/IPv4, lista de portas 1–65535 e
  timeout finito positivo. URL e IPv6 continuam rejeitados.
- O limite de 1024 hosts/32 portas reduz risco de uso acidental em blocos
  grandes; o operador ainda deve ter autorização explícita (§10).
- Exaustão de descritores é reportada como condição do scanner, com orientação
  acionável (§4.2).
- Nenhuma dependência externa adicionada; produto continua stdlib-only e
  independente de IA (§2).

## 6. Limitações

- Só IPv4.
- Sem ICMP/ARP/SYN scan; um firewall que descarta TCP pode ocultar um host up.
- O scan de portas continua limitado a um alvo por execução; `discover` encontra
  hosts, mas não encadeia automaticamente um scan de portas em cada um.
- Portas de sinal são tentadas sequencialmente por host; o paralelismo é entre
  hosts.
- Sem saída JSON/CSV, perfis gerenciáveis ou identificação de serviços.

## 7. Próximos passos

1. Revisão independente deste incremento (agente Revisor/QA, §3.3/§3.6), com
   testes adversariais de CIDR, concorrência e interrupção.
2. Interface de administração de perfis e registros locais (roadmap README #1).
3. Identificação de serviços observados com evidência e confiança (§6.4).
4. Saída estruturada (JSON/CSV) antes de relatórios (§11/§16 Fase 6).
5. Manter pendente a decisão humana sobre a política do `NETWORK_SCANNER_DB_PATH`
   (VAL-006 do Ciclo 001).

## 8. Correções pós-revisão (2026-12-01)

As revisões independentes (`REVIEW_CYCLE_002.md` e
`SECURITY_REVIEW_CYCLE_002.md`) registraram achados P3. Todos foram corrigidos
neste mesmo incremento, cada um com teste de regressão:

| Achado | Correção | Teste de regressão |
|---|---|---|
| REV-001 — limite de 1024 não aplicado a hostnames | `expand_target` compara o total resolvido com `max_hosts` antes de devolver | `test_hostname_above_the_limit_is_rejected`, `test_hostname_at_the_limit_is_accepted` |
| REV-003 — saída por EMFILE sem resumo | `_print_discovery_summary` usada nos três caminhos de saída (normal, EMFILE por worker e por submissão) | `test_file_descriptor_exhaustion_has_actionable_error` (resumo parcial 0/2), `test_file_descriptor_exhaustion_while_submitting_also_summarizes` |
| REV-004 — dedup de portas e normalização de CIDR não documentados | README documenta ambos e o limite aplicado a hostnames | verificação documental |
| SEC2-001 — `--timeout` sem teto | `MAX_DISCOVERY_TIMEOUT = 300` e `_discovery_timeout` restrito ao subcomando `discover` (o scan e a comunicação preservam o comportamento anterior) | `test_discover_rejects_timeout_above_the_cap`, `test_discover_accepts_timeout_at_the_cap` |

Escopo do teto: apenas o `discover`. Os comandos de scan e de comunicação
continuam aceitando os valores que já aceitavam; alterar esse contrato exigiria
decisão de compatibilidade própria.

Resultado após as correções:

```
$ python3 -m unittest discover -s tests
Ran 181 tests in 3.627s

OK
```

Verificações manuais das correções:

| Comando | Resultado |
|---|---|
| `discover 127.0.0.1 --timeout 301` | `error: argument --timeout: timeout must be at most 300 seconds`; exit 2 |
| `discover 127.0.0.1 --timeout 300 --ports 9 -v` | aceito e executado; exit 0 |
| `ulimit -n 16; discover 192.0.2.0/28 --concurrency 16 -v` | mensagem acionável seguida de `0 host(s) up out of 14 scanned`; exit 1 |

REV-002 (endereço `0.0.0.0` tratado como alcançável pelo kernel) permanece como
comportamento pré-existente do scan, não introduzido por este incremento, e não
foi alterado.
