# Estado da campanha

**Última atualização:** 2027-01-01, Fase 1 concluída.

## Onde parou

Fase 1 (protocolo) concluída: `PROTOCOLO.md` e `00_protocolo/plano_execucao.csv`
(1.600 linhas, 400 por campanha) escritos e prestes a ser commitados.

## Próximo passo

Fase 2: construir geradores, executor e análise em `ferramentas/`. Testar
geradores contra o TShark (não contra o NEXUS). Testar se a análise
detecta erro injetado de propósito. Rodar piloto de 5% de cada campanha em
`01_dados_brutos/extras/`. Depois, tag local `protocolo-congelado` e
apresentar ao autor o resumo do protocolo + tempo estimado antes da Fase 3.

## Decisões já tomadas (não reabrir sem registrar em DIARIO.md)

- VERSAO = `ecb8f97b3fc8062458c927f278e4499a2f289880` (branch
  `feature/preprocessing-engine`, após commit de congelamento). Branch da
  campanha: `experimentos/campanha-400`.
- pandoc ausente → só `relatorio.md`, sem `.odt`.
- `tc netem` funciona sem sudo dentro de `unshare -Urn`.

## Pendências conhecidas

- Confirmar empiricamente em D2 se o OpenSSL local recusa handshake
  TLS 1.0/1.1 (afeta se o bug de TLS é observável nesta máquina ou vira
  limitação de ambiente).
- `tests/tools/generate_app_captures.py` não é parametrizado por semente —
  precisa de adaptação (ou wrapper) para gerar 40 capturas distintas por
  família em C04/C05/C06.
