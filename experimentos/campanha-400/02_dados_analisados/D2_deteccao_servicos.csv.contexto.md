# Contexto: D2_deteccao_servicos.csv

## O que esta tabela mostra
Para cada serviço (SSH, TLS) e classe (positivo = deveria ser
sinalizado; negativo = não deveria), quantos dos casos rodados
oficialmente foram de fato detectados pelo `vuln` do NEXUS, com IC95%
de Wilson.

## Que pergunta ela ajuda a responder
D2 (achado confirmado por leitura de código na Fase 0, seção 5.4 do
PROTOCOLO.md): `check_outdated_ssh`/`check_old_ssh_version` nunca
disparam; `check_obsolete_tls` não pôde ser testado empiricamente em
TLS 1.0/1.1 (LIM-001).

## O que é uma linha
Um (serviço, classe) — ex.: (ssh, antiga).

## Como os dados foram produzidos
`ferramentas/analisar_d2.py`, lendo `01_dados_brutos/D_deteccao/D2.csv`.
Linhas com `status != ok` (ex.: `falha_ambiente` por LIM-001) entram na
coluna `n_falha_ambiente` e NÃO contam no denominador da revocação —
célula vazia/"indefinido" quando não há casos avaliáveis, nunca 0.

## Ambiente
Mesmo de D1.csv — ver `00_protocolo/ambiente.json`.

## Colunas
| Nome | Significado | Unidade | Tipo |
|---|---|---|---|
| servico | ssh ou tls | - | texto |
| classe | antiga/atual (ssh) ou obsoleta/atual (tls) | - | texto |
| n_avaliado | casos com status=ok | contagem | inteiro |
| n_falha_ambiente | casos que não puderam ser medidos (ex.: LIM-001) | contagem | inteiro |
| n_detectado | casos com detectado=True | contagem | inteiro |
| taxa_deteccao | n_detectado / n_avaliado | proporção ou "indefinido" | float ou texto |
| ic95_lo / ic95_hi | IC95% de Wilson da taxa de detecção | proporção | float |

## Uma linha explicada
`servico=ssh, classe=antiga, n_avaliado=20, n_detectado=0,
taxa_deteccao=0.0, ic95_hi=0.168...` — nos 20 banners OpenSSH 4-7
testados (deveriam disparar `check_outdated_ssh`), nenhum disparou; o
IC95% de Wilson diz que a revocação verdadeira é, no máximo,
~16,8% — compatível com revocação zero, não com "quase sempre
detecta, só não pegamos essa amostra".

## Números de controle
Ver saída de `analisar_d2.py`.

## O que estes dados NÃO permitem concluir
Não dizem nada sobre outras verificações de SSH/TLS do NEXUS além de
`check_outdated_ssh`, `check_old_ssh_version` e `check_obsolete_tls`
— só essas três foram auditadas e testadas.

## Bugs, limitações e desvios ligados
LIM-001 (TLS 1.0/1.1 não negociável nesta máquina). Achado de leitura
de código na Fase 0 (ver DIARIO.md) confirmado empiricamente aqui.
