# PROJECT_INVENTORY.md — Inventário Técnico (Fase 0)

**Gerado por:** Engineering Planner
**Data:** 2026-11-30
**Repositório:** /home/marcelo/projetos/scan
**Commit analisado:** 06e63aa ("feat: Network Scanner CLI with TCP/UDP discovery, raw communication sessions and complete test suite")
**Branch:** main (remoto origin/main sincronizado)
**Estado do Git:** working tree limpa; apenas `AGENTS.md` untracked (arquivo de governança, não é código de produção)

---

## 1. Stack e ambiente

| Item | Valor |
|---|---|
| Linguagem | Python (biblioteca padrão apenas; **zero dependências externas**) |
| Versão mínima declarada | Python 3.10 (README + AGENTS.md) |
| Versão instalada no host | Python 3.12.3 (/usr/bin/python3) |
| Gerenciador de pacotes / venv | inexistentes (sem requirements.txt, pyproject.toml, setup.py) |
| Testes | `unittest` (`python3 -m unittest discover -s tests`) |
| Banco | SQLite (stdlib `sqlite3`), path `~/.network-scanner/knowledge.sqlite3`, override por `NETWORK_SCANNER_DB_PATH` |
| Único acesso de rede externa | download do CSV IANA em `--update-knowledge` (HTTPS, timeout 10s, limite 16 MB) |
| CI/CD | não encontrado |

## 2. Estrutura de módulos (monólito modular por domínios)

| Domínio | Arquivos | LOC | Responsabilidade |
|---|---|---|---|
| Entrada | `main.py` | 254 | Orquestrador: scan, comunicação, apresentação, `--update-knowledge` |
| CLI | `CLI/parser.py`, `CLI/banner.py` | 242 | Parsing/validação de argumentos; banner ASCII |
| Discovery | `discovery/dns.py`, `result.py`, `tcp.py`, `udp.py` | 145 | Resolução IPv4, formato ScanResult, probes TCP/UDP |
| Fingerprint | `fingerprint/OS.py` | 81 | Modelos de avaliação/evidência de SO (sem coleta de sinais) |
| Network | `network/client.py`, `server.py`, `session.py`, `interactive.py`, `errors.py`, `__init__.py` | 512 | Sessões TCP/UDP, clientes, listeners, ponte stdin/stdout, erros esperados |
| Knowledge | `knowledge/api.py`, `database.py`, `repository.py`, `models.py`, `profiles.json`, `__init__.py` | — | Base SQLite de portas/perfis, sync CSV IANA transacional |

**Totais de código:** 25 arquivos `.py`; ~1.533 LOC de produção (excl. testes); 1.632 LOC de testes (5 arquivos); 3.165 LOC no total.

## 3. Testes — baseline executado (evidência)

Comando: `python3 -m unittest discover -s tests -v`
Resultado: **115 testes, todos OK, 0.428s** (nenhuma falha, nenhum skip registrado no tail).
Cobertura: validação de target, concorrência, comandos de comunicação, sessões TCP/UDP em loopback, DNS mockado, persistência SQLite, parsing/rollback do CSV IANA, estados dos probes.

Observação estrutural: `discovery/`, `CLI/` e `fingerprint/` **não possuem `__init__.py`** (só `network/` e `knowledge/` têm). Funciona via namespace packages do Python 3.3+, confirmado pelos testes que passam — registrar como achado de arquitetura, não como blocker.

## 4. Integrações e superfícies externas

1. **Resolução DNS** — `socket.getaddrinfo` (resolver do SO), usado em scan e clientes.
2. **Download IANA** — `urllib.request` com HTTPS, User-Agent fixo, validação de colunas/linhas antes de tocar o DB; substituição transacional (`replace_iana_entries`).
3. **Sockets** — `socket.create_connection` (TCP scan), socket UDP conectado (scan), listeners TCP (1 conexão, `SO_REUSEADDR`) e UDP (datagramas, resposta ao último peer).
4. **Filesystem** — leitura de `knowledge/profiles.json`; criação do diretório do DB; override de path por variável de ambiente.
5. **stdin/stdout** — ponte binária via `selectors` (modo interativo dos comandos de comunicação).

## 5. Documentação e governança

- `AGENTS.md` (28.9 KB): governança, arquitetura alvo, fases de evolução, regras de autonomia dos agentes. **Untracked no git.**
- `README.md` (14.2 KB): estado real do MVP, uso, arquitetura, limitações, roadmap. Alinhado ao código (OS fingerprint explicitamente `unknown`, UDP `open|filtered` sem confirmação, etc.).
- `DEVELOPMENT_HISTORY.md` (50.6 KB): histórico de desenvolvimento (ignorado pelo .gitignore).
- `docs/audit/` não existia antes deste ciclo — criado agora.

## 6. Riscos iniciais mapeados (a confirmar pelos auditores)

- CLI de comunicação aceita `--bind-address 0.0.0.0` (exposição de listener — documentada, mas auditar defaults e mensagens).
- Ferramenta de scan de rede: auditar validação de escopo, limites, DoS acidental, injeção via hostname.
- `urllib` download: validar tratamento de redirect/HTTP, limites (já há limites de tamanho/linhas).
- Ausência de `__init__.py` em pacotes; `main.py` com 254 LOC misturando orquestração e apresentação.
- `fingerprint/OS.py` é somente modelo — o `--os-fingerprint` sempre reporta `unknown` (comportamento honesto, documentado).

## 7. Próximo passo

Fase 1 — auditoria paralela somente-leitura: `qa-analyst` e `security-auditor` sobre o commit 06e63aa.