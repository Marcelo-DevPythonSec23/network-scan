# Contexto: V_perda_por_taxa.csv

## O que esta tabela mostra
Perda (fila + kernel) e latência de fila (p99), por taxa alvo e perfil
(udp / tcp_http), na campanha V (velocidade ao vivo).

## Que pergunta ela ajuda a responder
H4: "a maior taxa sem perda está entre 10.000 e 20.000 pps no perfil
UDP". Também dá contexto para a curva de perda por taxa pedida na
seção 5.2 do PROTOCOLO.md.

## O que é uma linha
Uma combinação (taxa_pps, perfil).

## Como os dados foram produzidos
`ferramentas/analisar_v.py`. "Perda" aqui é `loss_fila + loss_kernel`
(não inclui perda de interface, contada à parte). `proporcao_sem_perda`
é a fração de execuções daquela condição com perda total zero, com IC95%
de Wilson — CLAUDE.md seção 5.2 avisa que "com 25 repetições sem nenhuma
perda, o IC95% unilateral ainda admite até 11,3% de execuções com
perda", então não escrever "nunca perde" só porque a amostra do piloto
(n pequeno) não mostrou perda.

## Ambiente
Ver `00_protocolo/ambiente.json`.

## Colunas
| Nome | Significado | Unidade | Tipo |
|---|---|---|---|
| taxa_pps | taxa alvo de envio | pacotes/s | inteiro |
| perfil | udp ou tcp_http | - | texto |
| n | execuções nessa condição | contagem | inteiro |
| n_com_perda | quantas tiveram perda > 0 | contagem | inteiro |
| perda_pct_mediana / perda_pct_max | perda como % dos pacotes enviados | % | float |
| proporcao_sem_perda | (n - n_com_perda) / n | proporção | float |
| proporcao_sem_perda_ic95_lo/hi | IC95% de Wilson | proporção | float |
| latencia_fila_p99_mediana_s | mediana do p99 de latência de fila | segundos | float |

## Números de controle
Ver saída de `analisar_v.py`.

## O que estes dados NÃO permitem concluir
Com `n` pequeno (piloto: 1-2 execuções por condição), `proporcao_sem_perda`
não é confiável — ver o aviso de Wilson acima. H4 só pode ser decidida
com as 25 repetições oficiais por condição.

## Bugs, limitações e desvios ligados
Nenhum.
