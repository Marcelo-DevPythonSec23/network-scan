# Contexto: D1_matriz_confusao.csv

## O que esta tabela mostra
Matriz de confusão (VP/FP/FN/VN) do NEXUS contra o gabarito do gerador,
por regra de diagnóstico e por nível de perda simulada na captura.
Cada célula soma as sessões de TODAS as capturas-base relevantes àquela
regra (bases de anomalia construídas para essa regra + as 32 bases de
perfil "normal", que avaliam as 8 regras).

## Que pergunta ela ajuda a responder
H2 (precisão/revocação caem com perda) e H5 (política alternativa reduz
falsos positivos) — ver PROTOCOLO.md.

## O que é uma linha
Uma combinação (regra de diagnóstico, nível de perda simulada em %).

## Como os dados foram produzidos
`ferramentas/analisar_d1.py`, lendo `01_dados_brutos/D_deteccao/D1.csv` e
`D1_pares_sessao_regra.csv`. IC95% de precisão/revocação por Wilson
(proporção simples) e por bootstrap agrupado por captura-base (10.000
reamostragens, respeitando que sessões da mesma base não são
independentes — CLAUDE.md seção 7.1). Segundo cálculo independente:
os totais de VP/FP/FN/VN das bases de anomalia foram conferidos contra
as colunas já calculadas pelo executor em D1.csv (ver
`conferir_segundo_calculo` no script).

## Ambiente
Mesmo de D1.csv/D2.csv — ver `00_protocolo/ambiente.json`.

## Colunas
| Nome | Significado | Unidade | Tipo | Origem |
|---|---|---|---|---|
| regra | regra de diagnóstico do NEXUS | - | texto | D1.csv condicao.regra / D1_pares_sessao_regra.csv |
| perda_pct | nível de perda simulada na captura | % | inteiro | D1.csv condicao.perda_pct |
| vp/fp/fn/vn | verdadeiro/falso positivo/negativo | contagem de sessões | inteiro | recalculado desta análise |
| n_sessoes | vp+fp+fn+vn | contagem | inteiro | calculado |
| precisao/revocacao/f1/taxa_fp/mcc | métricas de classificação | proporção (0-1) ou "indefinido" | float ou texto | calculado, ver ferramentas/estatistica.py |
| precisao_ic95_lo/hi | IC95% de Wilson da precisão | proporção | float | ferramentas/estatistica.wilson_ic |
| revocacao_ic95_lo/hi | IC95% de Wilson da revocação | proporção | float | ferramentas/estatistica.wilson_ic |
| revocacao_bootstrap_agrupado_lo/hi | IC95% da revocação, bootstrap por base | proporção | float | ferramentas/estatistica.bootstrap_agrupado |

## Números de controle
Ver saída de `analisar_d1.py` (imprime divergências do segundo cálculo,
se houver, e a contagem de linhas escritas).

## O que estes dados NÃO permitem concluir
Bases de ANOMALIA só avaliam sua própria regra-alvo (decisão do
executor, não desta análise) — uma base construída para
`tcp.retransmission` não testa se suas sessões não-anômalas disparam
`dns.servfail`, por exemplo. Esse tipo de falso positivo cruzado só é
coberto pelas 32 bases de perfil "normal". Não generalizar a taxa de
falso positivo de uma regra para tráfego fora dos 8 perfis testados.

## Bugs, limitações e desvios ligados
Nenhum específico desta tabela. Ver DIARIO.md para os desvios do
gerador/executor de D1 (DESVIO-003, DESVIO-004).
