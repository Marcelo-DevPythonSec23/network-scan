# Auditoria de Segurança — EVO-015

Escopo: alterações das Etapas I–V (extração de handlers, tipagem, lint, testes e
CI). Revisão defensiva, sem introduzir funcionalidade ofensiva.

## Superfícies revisadas

| Área | Verificação | Resultado |
|---|---|---|
| SQL | Interpolação de tabela em `knowledge/vuln_repository.py` | Nomes vêm de tupla constante; valores usam `?` — **sem injeção** |
| SQL | Consultas de conhecimento/perfis/vulnerabilidades | Parametrizadas — **ok** |
| Command injection | `subprocess`/`os.system`/`eval`/`exec` no runtime | Apenas em testes (`subprocess.Popen`), **ausente no produto** |
| Path traversal | `read_pcap(args.file)` | Caminho informado pelo operador na CLI; comportamento esperado |
| Deserialization | `pickle`/`marshal`/`yaml.load` insecuro | **Não utilizados** |
| Terminal | `safe_terminal_text` (ANSI/controle) | Preservado; banners/IANA escapados |
| CSV | `_safe_cell` (fórmulas `= + - @ \t \r`) | Preservado; JSON mantém valor original |
| Sockets | Fechamento e EMFILE/ENFILE | Handlers mantêm `finally`/context managers e mensagem acionável |
| Concorrência | `run_ordered_jobs` | Exceções isoladas por item; ordem determinística; sem estado global mutável |
| Plugins | Carregamento por caminho e execução | Executa código local do operador; superfície **pré-existente**, não ampliada |
| Dependências | Runtime | Apenas stdlib; dev-tools só na CI |
| Segredos | Repositório | Nenhum segredo/banco/artefato temporário rastreado |

## Achados e tratamento

1. **SEC-EVO015-01 — Plugins executam código arbitrário (residual).**
   `plugins/registry.py` carrega módulos `.py` de um diretório e chama `run`.
   É a natureza do sistema de plugins; a fronteira é o operador local. Não houve
   ampliação nesta missão. Mitigação: execução com timeout e isolamento de erro.

2. **SEC-EVO015-02 — Timeout de plugin não interrompe thread (residual).**
   `ThreadPoolExecutor` com `future.result(timeout=...)` limita a espera, mas não
   mata código travado. Risco aceito e documentado; alternativa exigiria processo
   separado (fora do escopo).

3. **SEC-EVO015-03 — SQL com nome de tabela interpolado (verificado seguro).**
   Apenas nomes de uma tupla fixa em `_replace_children`; nenhum dado de usuário.

4. **SEC-EVO015-04 — Bug de `limitations` como string (corrigido).**
   Era um defeito de contrato (não de segurança), corrigido para tupla; evita
   iteração indevida de caracteres no relatório.

5. **SEC-EVO015-05 — Nome obsoleto `packets` na captura ao vivo (corrigido).**
   Substituído por `live_packets`; remove `NameError` no fluxo de resumo.

## Validação de integridade do banco

- Banco real do usuário verificado **somente leitura**:
  `PRAGMA integrity_check = ok`, `PRAGMA foreign_key_check` = 0 violações,
  14 tabelas.
- Banco de teste em `/tmp/opencode/evo015_vuln.sqlite3`: 4 CVEs semeadas,
  re-seed idempotente (4), todas as referências `https://`, busca parametrizada
  funcional, CVE inexistente levanta `VulnerabilityNotFoundError`.

## Conclusão

A refatoração não introduziu vulnerabilidades conhecidas nem ampliou a superfície
de ataque. Riscos residuais estão ligados ao modelo de plugins e são
inerentes/aceitos. Sem exposição de segredos. Recomenda-se revisão humana antes
do merge.
