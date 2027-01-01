# Contexto: V_h4_maior_taxa_sem_perda.csv

## O que esta tabela mostra
Uma linha só, com o veredito de H4: a maior taxa (perfil UDP) em que
NENHUMA execução perdeu pacotes, e se a maioria das execuções a
20.000 pps perdeu.

## Que pergunta ela ajuda a responder
H4 diretamente — ver PROTOCOLO.md.

## O que é uma linha
A campanha V inteira (perfil UDP), uma linha fixa.

## Como os dados foram produzidos
`ferramentas/analisar_v.py::analisar_h4`, a partir de
`V_perda_por_taxa.csv`. `h4_sustentada` exige as duas condições do
protocolo: zero perda em TODAS as execuções a 10.000 pps, e mais da
metade das execuções com perda a 20.000 pps.

## Ambiente
Ver `00_protocolo/ambiente.json`.

## Colunas
| Nome | Significado | Unidade | Tipo |
|---|---|---|---|
| maior_taxa_sem_perda_pps | maior taxa com proporcao_sem_perda=1.0 | pacotes/s | inteiro ou "indefinido" |
| n_10000pps / n_20000pps | quantas execuções a essas taxas | contagem | inteiro |
| n_com_perda_10000pps / n_com_perda_20000pps | quantas tiveram perda | contagem | inteiro |
| criterio_10000pps_sem_perda | nenhuma perda a 10k | booleano | - |
| criterio_20000pps_maioria_com_perda | maioria perdeu a 20k | booleano | - |
| h4_sustentada | os dois critérios juntos | booleano ou "indefinido" | - |

## O que estes dados NÃO permitem concluir
H4 "vale para a máquina usada, não para qualquer máquina" (CLAUDE.md
seção 2). Com dado de piloto, este veredito é preliminar.

## Bugs, limitações e desvios ligados
Nenhum.
