# Relatório Final — EVO-014: Network Vulnerability Intelligence

**Data:** 08/12/2026
**Branch:** `evolution/network-vulnerability-intelligence`
**Commit:** `3f145f7`
**Natureza:** relatório local — **não** publicado no GitHub.

---

## A. Diagnóstico inicial

**Estado original:** projeto com 441 testes OK, 13 comandos CLI, base SQLite de
conhecimento de portas (tabelas `ports`, `profiles`, `profile_ports`) e sistema
de verificação de vulnerabilidades baseado em assinaturas de banner
(`vuln/checks.py`).

**Problemas encontrados:**

1. A verificação de vulnerabilidades era **estática e embutida no código**:
   cada regra exigia alteração de software; não havia base consultável.
2. **Erros técnicos no levantamento** do `NETWORK_RESEARCH_INTELLIGENCE.md`
   (detectados na revisão desta missão):
   - CVE-2024-6387 tinha faixa de versões incorreta (prefixos 1.x–7.x);
   - CVE-2025-10230 tratava qualquer porta UDP 137 como vulnerável;
   - CVE-2026-4408/4480 compartilhavam regra genérica por SMB/porta 445;
   - CVE-2024-26227 tratava exposição da porta DNS como confirmação.
3. Não havia distinção entre **dado oficial, inferência e hipótese** nos
   relatórios de segurança.
4. Não havia motor que comparasse **evidência coletada** com **condições de
   exploração documentadas**.

## B. Vulnerabilidades

### Validadas e registradas na base inicial (4)

| CVE | Produto | Correção aplicada nesta missão | Fonte primária |
|---|---|---|---|
| CVE-2024-6387 | OpenSSH sshd | Faixa corrigida para **8.5p1 até 9.7p1 inclusive**; correção 9.8p1. Banner não é prova definitiva (backport). | Release notes OpenSSH 9.8 |
| CVE-2025-10230 | Samba WINS hook | **Três condições simultâneas**: wins support habilitado + wins hook definido + server role AD DC. Porta 137 isolada → não vulnerável. Corrigido em 4.23.2/4.22.5/4.21.9. | Samba security advisory |
| CVE-2026-143152 | Linux kernel TCP | Registrado com limitação explícita: PCAP isolado **não** confirma coalescência de SKBs nem UAF; exige kTLS/TCP_ZEROCOPY_RECEIVE + inventário do ambiente. | Registro CVE + comunidade (kind `secondary`) |
| CVE-2024-26227 | Windows DNS Server | Porta DNS exposta **não** confirma; exige privilégios de consulta DNS (CVSS PR:H) e timing. | Microsoft MSRC |

### Corrigidas no levantamento
As quatro acima (§2.1 do AGENTS.md).

### Descartadas / não registradas
As demais CVEs do relatório de pesquisa (CVE-2024-2169, CVE-2023-32067,
CVE-2025-20134, CVE-2024-25629, CVE-2014-0160, CVE-2014-3566) **não** foram
inseridas nesta etapa porque seus registros no documento de pesquisa ainda
carregavam imprecisições que exigiriam revalidação individual completa.
Elas permanecem documentadas em `docs/research/` para inclusão futura após
validação primária dedicada — decisão alinhada ao AGENTS.md §5 ("não cadastre
automaticamente todas as CVEs da pesquisa").

### Limitações de detecção registradas
Cada registro declara `remote_detection` (`possible`/`not_detectable`/
`inconclusive`), `limitations` textuais e as limitações por método de detecção.

## C. Banco de inteligência

**Arquitetura:** evolução do SQLite existente (`knowledge/database.py`), **não**
criação de banco redundante — determinado pelo AGENTS.md §3.

**Schema (10 tabelas + metadados):**

```
vulnerabilities                    (PK cve_id, CHECK de severidade/CVSS/formato CVE)
vulnerability_references           (FK cve_id, PK (cve_id,url))
vulnerability_affected_versions    (FK cve_id)
vulnerability_fixed_versions       (FK cve_id, backport_note)
vulnerability_conditions           (FK cve_id, flags de config/autenticação)
vulnerability_detection_methods    (FK cve_id, remote_detection)
vulnerability_categories           (FK cve_id, N:N)
vulnerability_protocols            (FK cve_id, N:N)
vulnerability_limitations          (FK cve_id)
schema_metadata                    (chave/valor — vuln_schema_version=1)
```

**Integridade:** `PRAGMA foreign_keys = ON`; CHECK constraints para CVE ID,
CVSS 0–10, CWE, severidade, status de verificação; ON DELETE CASCADE.
**Migração segura:** `CREATE TABLE IF NOT EXISTS` + versão em `schema_metadata`;
nenhum banco existente é destruído ou sobrescrito (verificado: tabelas
`ports`/`profiles`/`profile_ports` preservadas).

**Inicialização:** semeadura idempotente via `INSERT OR REPLACE` por CVE ID —
execuções repetidas não duplicam (teste `test_seeding_is_idempotent`).

**Consultas:** todas com parâmetros vinculados; paginação obrigatória
(`limit` 1–100, `offset` ≥ 0); `list`/`search` nunca carregam a base inteira.

## D. CLI

```
python3 main.py cve list [--limit N] [--offset N] [--sort cve|severity|published_date|cvss] [--format text|json|csv]
python3 main.py cve show CVE-YYYY-NNNN [-v] [--format ...]
python3 main.py cve search [KEYWORD] [--product|--vendor|--category|--protocol|--severity|--cwe|--year|--exploitation-status|--verification-status ...] [--format ...]
python3 main.py cve stats [--format ...]
```

Exemplos reais executados:

```
$ python3 main.py cve list --limit 5
CVE-2024-26227 | high | Windows Server | DNS,Network Services,Windows Networking | 2024 | official | ...
CVE-2024-6387  | high | OpenSSH       | Linux Kernel,Network Services,SSH        | 2024 | official | ...
CVE-2025-10230 | critical | Samba    | Network Services,SMB                     | 2025 | official | ...
CVE-2026-143152| critical | Linux kernel | Linux Kernel,Packet Processing,TCP/IP | 2026 | secondary | ...

$ python3 main.py cve stats
total CVEs: 4
by severity: critical: 2, high: 2
known exploited: 1

$ python3 main.py cve show CVE-2024-6387   (trecho)
  severity: high (official)
  cvss: 8.1
  affected versions:
    - OpenSSH OpenSSH portable: >= 8.5p1, <= 9.7p1 — Fonte primaria: release notes do OpenSSH 9.8...
```

Códigos de retorno verificados: `0` (sucesso), `2` (argumento inválido, CVE
inexistente, subcomando ausente), sem traceback em entradas inválidas.

## E. Motor de avaliação

**Estratégia:** `assessment/vuln_engine.py` compara `VulnerabilityEvidence`
(alvo, porta, produto, versão observada, condições observadas/ausentes,
método, confiabilidade) com o registro e decide o estado:

| Estado | Regra implementada |
|---|---|
| `PATCHED` | versão observada ≥ versão corrigida registrada |
| `NOT_AFFECTED` | produto divergente, fora da faixa afetada, ou pré-condições observadas ausentes |
| `CONFIRMED` | versão na faixa afetada **e** confiabilidade `authenticated` |
| `POSSIBLE` | versão na faixa afetada com coleta remota (backport possível) |
| `INCONCLUSIVE` | sem versão observada (porta/banner sem versão) |

**Evidências preservadas:** CVE referenciada, valor observado, método,
confiabilidade, justificativa textual e timestamp em cada avaliação.

**Limitação central:** nenhum estado `CONFIRMED` é produzido a partir de
banner remoto — regra verificada por teste dedicado
(`test_remote_banner_in_affected_range_is_possible_not_confirmed`).

## F. Evoluções técnicas

**Implementadas:** schema versionado, repositório com queries seguras, seed
validado, CLI `cve` (4 subcomandos × 3 formatos), motor de avaliação com 5
estados, 46 testes novos, README.

**Justificativa:** os itens são dependentes entre si (schema → repositório →
seed → CLI → motor) e fecham os critérios de conclusão §13.

**Descartadas nesta etapa:**
- Atualização automática da base via Internet — exigiria nova fonte de
  download, validação e conflicita com a regra de "não acessar rede
  implicitamente"; fica como evolução futura.
- Exportação STIX/TAXII — avaliada como `NEW MODULE` no relatório de pesquisa;
  adiada por escopo.
- Inserção das 8 CVEs restantes do relatório de pesquisa — depende de
  revalidação primária individual (§B).

**Futuras:** carga validada das demais CVEs, exportação STIX 2.1, consulta por
CISA KEV, correlação automática do motor com resultados de `scan`/`services`.

## G. Qualidade

```
$ python3 -m unittest discover -s tests
Ran 487 tests in 17.881s
OK
```

- 441 → **487 testes** (+46); zero regressões; nenhum teste removido.
- Cobertura nova: schema/migração, idempotência, modelos inválidos, paginação,
  filtros, SQL injection, base vazia sem números inventados, 5 estados do motor,
  CLI (texto/JSON/CSV, CVE inexistente, argumentos inválidos, códigos).
- **Limitação conhecida:** análise estática automatizada (ruff/bandit) ausente
  no ambiente; a auditoria de segurança foi manual + revisão de código.

## H. GitHub

- **Branch:** `evolution/network-vulnerability-intelligence`
- **Commit:** `3f145f7` — 9 arquivos, +2751/−6
- **Push:** confirmado pelo remote (`* [new branch]`), GitHub retornou link de PR
- **Link da branch:** https://github.com/Marcelo-DevPythonSec23/network-scan/tree/evolution/network-vulnerability-intelligence
- **Link para PR:** https://github.com/Marcelo-DevPythonSec23/network-scan/pull/new/evolution/network-vulnerability-intelligence
- `main` não foi alterada; nenhum force push; nenhum reset.

## Critérios de conclusão (§13) — status

| Critério | Status |
|---|---|
| Arquitetura original respeitada | ✅ (SQLite existente evoluído, 13 comandos preservados) |
| CVEs revisadas individualmente | ✅ (4 validadas contra fonte primária; 8 explicitamente adiadas com justificativa) |
| Erros técnicos corrigidos | ✅ (§B) |
| Banco de inteligência funcional | ✅ (10 tabelas, versionado, migração segura) |
| CLI listar/consultar/pesquisar | ✅ (+ stats, + JSON/CSV) |
| Registros iniciais validados | ✅ (4, idempotentes) |
| Motor não confunde exposição com confirmação | ✅ (teste dedicado) |
| Testes existentes funcionando | ✅ (487 OK) |
| Novos testes implementados | ✅ (46) |
| Documentação reflete a implementação | ✅ (README com exemplos reais) |
| README atualizado | ✅ |
| Branch nova criada | ✅ |
| Branch enviada ao GitHub | ✅ (confirmado pelo remote) |
| Relatório final local | ✅ (este arquivo) |
