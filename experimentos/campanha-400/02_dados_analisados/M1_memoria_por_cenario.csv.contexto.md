# Contexto: M1_memoria_por_cenario.csv

## O que esta tabela mostra
Resumo estatístico (n, mediana, quartis, min, max, IC95%) do pico de
RSS (MiB) em leitura de arquivo (M1), por cenário/tamanho/modo.

## Que pergunta ela ajuda a responder
Contexto para H3 (memória ao vivo), mas M1 em si não é "ao vivo" — serve
para comparar o custo de `traffic debug` (carrega tudo) contra
`traffic monitor --read` (processa em fluxo) no mesmo cenário.

## O que é uma linha
Uma combinação (cenário, tamanho, modo).

## Como os dados foram produzidos
`ferramentas/analisar_m.py`, lendo `01_dados_brutos/M_memoria/M.csv`
(ou o piloto em `extras/piloto_m/`, se a coleta oficial ainda não
existir — ver a coluna de origem nesta mesma pasta/commit para saber
qual foi usada).

## Ambiente
Ver `00_protocolo/ambiente.json`.

## Colunas
| Nome | Significado | Unidade | Tipo |
|---|---|---|---|
| cenario | um_fluxo / pacotes_pequenos / muitos_fluxos / degradado | - | texto |
| tamanho | pacotes na captura de entrada | contagem | inteiro |
| modo | traffic_debug ou traffic_monitor_read | - | texto |
| n | quantas repetições entraram | contagem | inteiro |
| mediana, q1, q3, minimo, maximo, media, desvio_padrao, variancia, coeficiente_variacao | estatísticas do pico de RSS | MiB | float |
| ic95_mediana_lo/hi | IC95% da mediana por bootstrap | MiB | float |

## Números de controle
Ver saída de `analisar_m.py`.

## O que estes dados NÃO permitem concluir
Com `n` pequeno (piloto: no máximo 1-2 repetições por condição), os
IC95% não são informativos — servem só para validar que o cálculo
funciona, não para conclusão científica. Isso só muda com a coleta
oficial (10 repetições por condição).

## Bugs, limitações e desvios ligados
Nenhum.
