# Contexto: M2_memoria_por_taxa.csv / M_h3_pico_maximo.csv

## O que esta tabela mostra
`M2_memoria_por_taxa.csv`: resumo estatístico do pico de RSS (MiB) em
captura ao vivo (M2), por taxa e cenário.
`M_h3_pico_maximo.csv`: uma linha só, com o MAIOR rss_pico_bytes de
TODAS as execuções de M2 — é exatamente o critério de decisão de H3.

## Que pergunta ela ajuda a responder
H3: "a memória na captura ao vivo fica abaixo de Y_MEMORIA (512 MiB),
mesmo com taxa crescente" — critério de aceitação: o maior RSS de TODAS
as execuções ao vivo da campanha M fica abaixo do limite.

## O que é uma linha
`M2_memoria_por_taxa.csv`: uma combinação (taxa_pps, cenário).
`M_h3_pico_maximo.csv`: a campanha M2 inteira (uma linha fixa).

## Como os dados foram produzidos
`ferramentas/analisar_m.py::analisar_m2`. `h3_sustentada` é
`maior_rss_pico_mib < y_memoria_mib`, comparação direta, sem estatística
— H3 é sobre o PIOR caso observado, não uma média ou proporção.

## Ambiente
Ver `00_protocolo/ambiente.json`.

## Colunas (M_h3_pico_maximo.csv)
| Nome | Significado | Unidade | Tipo |
|---|---|---|---|
| n_execucoes_m2 | quantas execuções de M2 entraram no cálculo | contagem | inteiro |
| maior_rss_pico_mib | o maior pico de RSS observado | MiB | float |
| id_teste_do_maior | qual teste teve esse pico | - | texto |
| y_memoria_mib | limite do protocolo (512 MiB) | MiB | float |
| h3_sustentada | maior_rss_pico_mib < y_memoria_mib | booleano ou "indefinido" | - |

## Uma linha explicada
Com os dados do piloto (8/160 execuções, 5%): `maior_rss_pico_mib ≈ 754`
(`M-364`, `taxa_pps=20000`, `cenario=um_fluxo`), `y_memoria_mib = 512`,
`h3_sustentada = False` — **já no piloto**, 2 das 8 execuções
ultrapassam o limite (ver DIARIO.md, seção "Achado importante no piloto
de M2"). Isto é só o piloto; a decisão final de H3 usa a coleta oficial
completa (160 execuções), não o piloto.

## O que estes dados NÃO permitem concluir
Com dado de piloto, `h3_sustentada` aqui é só um alerta preliminar, não
o veredito final de H3 — o protocolo usa os 160 testes oficiais para
isso. Não usar o piloto para decidir H3, só a coleta completa.

## Bugs, limitações e desvios ligados
Ver DIARIO.md, seção "Achado importante no piloto de M2": um caso já
ultrapassa Y_MEMORIA no piloto; hipótese (não confirmada) é o timeout de
120s de fluxos parados não ser atingido numa janela de 60s.
