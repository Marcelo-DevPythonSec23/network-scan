# Contexto: D1_diferenca_perda_h2.csv

## O que esta tabela mostra
Para cada regra, a diferença pareada de revocação entre 20% e 0% de
perda simulada, calculada DENTRO da mesma captura-base (não entre bases
diferentes), com IC95% por bootstrap.

## Que pergunta ela ajuda a responder
H2: "a diferença pareada entre 0% e 20% de perda é negativa, com IC95%
que não inclui zero" (ver PROTOCOLO.md).

## O que é uma linha
Uma regra de diagnóstico.

## Como os dados foram produzidos
`ferramentas/analisar_d1.py::montar_diferenca_perda_h2`. Só usa bases
que têm pelo menos uma sessão com a anomalia em AMBOS os níveis de
perda (0% e 20%) — sem isso a revocação da base não é calculável nesse
nível.

## Ambiente
Mesmo de D1.csv.

## Colunas
| Nome | Significado | Unidade | Tipo |
|---|---|---|---|
| regra | regra de diagnóstico | - | texto |
| n_bases_pareadas | quantas capturas-base entraram no par | contagem | inteiro |
| diferenca_revocacao_20_menos_0 | revocação(20%) - revocação(0%) | proporção | float |
| ic95_lo / ic95_hi | intervalo de confiança 95% por bootstrap | proporção | float |

## Números de controle
Ver saída de `analisar_d1.py`.

## O que estes dados NÃO permitem concluir
IC que não inclui zero é evidência de diferença, não prova de causa
única — outros fatores correlacionados com a perda (mudança na
distribuição de tamanho de pacote, por exemplo) não foram isolados
experimentalmente.

## Bugs, limitações e desvios ligados
Nenhum específico.
