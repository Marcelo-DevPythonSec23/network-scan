# QA Analysis Report — Network Scanner

**Projeto:** Network Scanner
**Repositório:** `/home/marcelo/projetos/scan`
**Commit auditado:** `06e63aa` (branch `main`)
**Data:** 2026-12-01
**Autoria:** Engineering Planner — análise técnica em **modo somente leitura**

> **REGISTRO DE DELEGAÇÃO FALHA:** o agente `qa-analyst` foi acionado 5 vezes neste ciclo
> e falhou em todas: 2 por modelo indisponível (`deepseek-v4.1-flash`), 2 por encerrar
> sem persistir o relatório (`kimi-k3.1-pro`) e 1 por timeout de infraestrutura
> (`glm-5.3-flash`). Conforme regra de orquestração ("não permitir repetições sem
> progresso mensurável"), a análise técnica foi executada pelo Planner, que já havia
> lido integralmente todos os módulos na Fase 0. **Pendência registrada:** auditoria
> técnica independente dedicada continua pendente e deve ser repetida quando o
> subagente estiver disponível.

---

## 1. Escopo e metodologia

- Revisão manual de todo o código de produção: `main.py`, `CLI/`, `discovery/`,
  `fingerprint/OS.py`, `network/`, `knowledge/` (18 arquivos, ~1.533 LOC) e da suíte
  de testes (5 arquivos, 1.632 LOC).
- Execução da suíte: `python3 -m unittest discover -s tests` → **115 testes, OK**
  (baseline reproduzido em 01/12).
- Verificação dinâmica local: probes TCP em loopback, parser com entradas de borda,
  `resolve_ipv4` com FQDN, medição de tempo de resposta a SIGINT durante scan.
- Nenhuma varredura em hosts externos; nenhuma modificação de código.

## 2. Resumo

| Severidade | Quantidade | IDs |
|---|---|---|
| P0 (bloqueador) | 0 | — |
| P1 (alto) | 0 | — |
| P2 (médio) | 1 | QA-001 |
| P3 (baixo) | 9 | QA-002 … QA-010 |
| Total | 10 | |

Nota: os achados de severidade P1/P2/P3 de segurança estão no `SECURITY_AUDIT.md`
(1 P1, 3 P2, 4 P3); a consolidação está no `MASTER_REPORT.md`.

## 3. Achados detalhados

### QA-001 — Ctrl+C durante o scan demora até o timeout restante para encerrar (P2)

- **Componente:** `main.py:57-72, 238-240` (`_run_probe_jobs` + captura de `KeyboardInterrupt`)
- **Descrição:** o `ThreadPoolExecutor` usa threads não-daemon; o `concurrent.futures`
  registra `_python_exit` via `atexit`, que **dá join** nas threads em atividade na
  saída do interpretador. O `shutdown(wait=False, cancel_futures=True)` cancela jobs
  *não iniciados*, mas probes já em andamento (cada um com seu `--timeout`) terminam
  antes. Resultado: SIGINT é honrado somente depois que todos os probes em voo
  finalizarem.
- **Reprodução (executada):** scan de `192.0.2.1` (TEST-NET-1, drop) com
  `--timeout 6`; SIGINT em t=1.0s; processo encerrou em **t=6.23s**, exit 130
  mensagem "scan interrupted" correta, mas 5.2s de atraso. Com `--timeout 30` e
  concorrência alta, o atraso pode chegar a dezenas de segundos.
- **Impacto:** viola o requisito de encerramento correto de recursos e responsividade
  (AGENTS.md §12); em automações, cancelamentos parecem travados. Sem perda de dados.
- **Confiança:** Alta (evidência dinâmica + comportamento documentado do CPython).
- **Recomendação:** tornar os workers interrompíveis — p.ex. usar `os._exit(130)`
  após imprimir a mensagem de interrupção (encerramento imediato, sem join), ou
  sinalizar os probes via socket timeout curto + flag de cancelamento. Requer teste
  de regressão com medição de tempo.

### QA-002 — Apresentação de resultados tem head-of-line blocking (P3)

- **Componente:** `main.py:61-66`
- **Descrição:** os `future.result()` são consumidos na ordem de submissão; um probe
  lento na cabeça atrasa a exibição de resultados já concluídos.
- **Impacto:** cosmético/UX; comportamento **documentado no README** ("apresentados na
  ordem de IPs e portas selecionados"). Aceito como decisão de design nesta versão.
- **Recomendação:** permanece como está; revisar se houver demanda de exibição em
  tempo real.

### QA-003 — Validação de target inconsistente com FQDN de IPv4 e com hostnames (P3)

- **Componente:** `CLI/parser.py:21-37`; `discovery/dns.py`
- **Descrição:** `example.com.` é aceito (ponto final preservado na exibição), mas
  `10.0.0.1.` é **rejeitado** (cai no ramo "looks like IPv4"). Ambos são sintaxes
  FQDN válidas. Verificado dinamicamente.
- **Correção de evidência:** o `SECURITY_AUDIT.md` (SEC-007) afirma que
  `resolve_ipv4` remove o ponto final — **não ocorre** (verificado: `resolve_ipv4`
  chama `getaddrinfo` com o nome intacto; quem resolve o ponto final é o resolver
  do SO). O comportamento está correto; a descrição do achado estava incorreta.
- **Impacto:** baixo; confunde operadores e inconsistente.
- **Recomendação:** normalizar no parser (remover ponto final e exibir/guardar a
  forma normalizada) ou documentar explicitamente a assimetria. Com teste.

### QA-004 — Duplicação estrutural entre `connect_tcp` e `connect_udp` (P3)

- **Componente:** `network/client.py:23-69 vs 72-118`
- **Descrição:** dois laços de conexão quase idênticos (resolução, fonte, timeouts,
- seleção do último erro).
- **Impacto:** dívida de manutenção; risco de correções serem aplicadas em apenas
  um dos caminhos.
- **Recomendação:** unificar em um helper parametrizado por tipo de socket, com a
  suíte atual (24 testes de rede) como porteira. Prioridade baixa; **diferido**
  nesta correção para manter o lote de mudanças mínimo e verificável.

### QA-005 — API assimétrica: `tcp_listener` devolve socket cru, `udp_listener` devolve `NetworkSession` (P3)

- **Componente:** `network/server.py:13-15 vs 61-63`
- **Descrição:** a aceitação TCP exige dois passos (`tcp_listener` + `accept_tcp_session`);
  UDP entrega uma sessão pronta.
- **Impacto:** confusão de interface; risco de uso incorreto (esquecer accept/close).
- **Recomendação:** documento/arquitetura — alinhar contratos quando novo trabalho
  justificar; nenhuma correção obrigatória agora.

### QA-006 — `CLI/`, `discovery/`, `fingerprint/` sem `__init__.py` (namespace packages) (P3)

- **Componente:** estrutura de pacotes
- **Descrição:** verificado — só `network/` e `knowledge/` têm `__init__.py`. Funciona
  via namespace packages (PEP 420) porque `sys.path[0]` é a raiz do projeto; os 115
  testes passam executando da raiz.
- **Impacto:** risco de shadowing se houver outro módulo `discovery` instalado em
  ambiente do usuário; quebra futuros empacotamentos (`find_packages` não os inclui).
- **Recomendação:** criar `__init__.py` vazios/documentados nos três pacotes quando
  houver trabalho de empacotamento; registrar como dívida.

### QA-007 — `main.py` concentra orquestração e apresentação (P3)

- **Componente:** `main.py` (254 LOC)
- **Descrição:** loop de probes, formatação de saída e tratamento de exit codes no
  mesmo módulo.
- **Impacto:** dívida arquitetural **reconhecida no próprio README**; não bloqueia
  funcionalidade.
- **Recomendação:** separar apresentação quando surgir segundo formato de saída
  (JSON/export), conforme roadmap.

### QA-008 — Probe UDP descarta além de 1024 bytes da resposta (P3)

- **Componente:** `discovery/udp.py:21`
- **Descrição:** `recvfrom(1024)` lê um único fragmento; respostas maiores são
  truncadas silenciosamente.
- **Impacto:** não altera a classificação de estado (open/closed/open|filtered);
  perde conteúdo que hoje não é usado (não há banner grabbing).
- **Recomendação:** nenhuma ação obrigatória; registrar se evoluir para captura de banner.

### QA-009 — Entrada de terminal > 4096 bytes vira múltiplos datagramas UDP (P3)

- **Componente:** `network/interactive.py:79`
- **Descrição:** `os.read(stdin.fileno(), 4096)` por evento de select; linhas maiores
  geram N datagramas.
- **Impacto:** **documentado no README** ("datagrama de até 4096 bytes"); aceito.
- **Recomendação:** manter; revisar apenas com buffering de linha.

### QA-010 — Lacunas de suíte de testes (P3)

- **Componente:** `tests/`
- **Descrição:** a suíte é hermética (sem rede externa — verificado) e cobre bem o
  núcleo, mas não há testes para: (a) comportamento de redirecionamento em
  `knowledge/api.py` (corrobora SEC-003); (b) exaustão de descritores/EMFILE
  (corrobora SEC-008); (c) tempo de resposta a SIGINT (corrobora QA-001); (d) FQDN
  com ponto final (corrobora QA-003); (e) permissões do arquivo do banco criado
  (corrobora SEC-002).
- **Recomendação:** cada correção aprovada no ciclo deve vir acompanhada de teste de
  regressão — esses cinco pontos entram no lote do `qa-fixer`.

## 4. Áreas verificadas como adequadas (com evidência)

| Área | Verificação |
|---|---|
| Semântica TCP (`discovery/tcp.py`) | open/closed/unknown com `reason` categorizado; execution local confirma |
| Semântica UDP (`discovery/udp.py`) | open (resposta), closed (ICMP unreachable), open|filtered (timeout) — honesto |
| Persistência (`knowledge/`) | SQL parametrizado, transações com rollback testadas, CHECK constraints — 19 testes |
| Parsing IANA (`knowledge/api.py`) | limites de tamanho/linhas/faixas, duplicatas conflitantes rejeitadas — testado |
| Sessões (`network/session.py`) | ciclo de vida, timeouts, erro tipado, sem vazamento em testes de loopback |
| CLI (`CLI/parser.py`) | portas/timeouts/concurrency validados; help coeso |
| Testes | 115 testes OK; herméticos (nenhum toca rede externa) |
| `--os-fingerprint` | sempre `unknown` — comportamento honesto e documentado; não infere SO sem evidência |

## 5. Lista priorizada aprovada para correção

1. **QA-001 (P2)** — interrupção responsiva do scan + teste de regressão com medição de tempo.
2. **QA-003 (P3)** — normalizar FQDN com ponto final no parser + teste (absorve/corrige SEC-007).

Itens de dívida (QA-002, QA-004, QA-005, QA-006, QA-007, QA-008, QA-009) permanecem
registrados como pendências de arquitetura, sem correção obrigatória neste ciclo.