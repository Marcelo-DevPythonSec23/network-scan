# Contexto: C_concordancia_familia.csv

## O que esta tabela mostra
Para cada família de captura (C01-C10), a fração de campos comparados
entre NEXUS e TShark (ou a verdade do gerador, conforme o tipo de
campo) que concordaram, com IC95% de Wilson e por bootstrap agrupado
por captura individual.

## Que pergunta ela ajuda a responder
H1: "o NEXUS concorda com o TShark nos campos que ambos decodificam" —
critério de aceitação: limite inferior do IC95% >= X_CONCORDANCIA (99%,
ver CLAUDE.md seção 0). C10 fica fora de H1 por desenho (mede robustez,
não concordância).

## O que é uma linha
Uma família (C01 a C10).

## Como os dados foram produzidos
`ferramentas/analisar_c.py`, lendo `01_dados_brutos/C_confiabilidade/C.csv`.
O IC de Wilson trata cada CAMPO comparado como uma observação
independente (otimista); o bootstrap agrupado por CAPTURA corrige isso,
reamostrando capturas inteiras (todos os seus campos juntos) em vez de
campos soltos — é o IC que deve ser citado como principal.

## Ambiente
Mesmo de D1.csv — ver `00_protocolo/ambiente.json`.

## Colunas
| Nome | Significado | Unidade | Tipo |
|---|---|---|---|
| familia | C01 a C10 | - | texto |
| n_capturas | quantas capturas dessa família têm status=ok | contagem | inteiro |
| n_capturas_falha | capturas com status != ok | contagem | inteiro |
| campos_comparados_total | soma de campos_comparados de todas as capturas ok | contagem | inteiro |
| campos_concordantes_total | soma de campos_concordantes | contagem | inteiro |
| concordancia | campos_concordantes_total / campos_comparados_total | proporção ou "indefinido" | float ou texto |
| concordancia_wilson_lo/hi | IC95% de Wilson (campo como unidade) | proporção | float |
| concordancia_bootstrap_lo/hi | IC95% por bootstrap agrupado por captura (unidade real) | proporção | float |
| integridade_sha256_taxa | fração de fluxos TCP reassemblados com SHA-256 batendo (só C01-C03) | proporção ou vazio | float |
| determinismo_taxa | fração de capturas onde rodar duas vezes deu a mesma saída | proporção | float |

## Uma linha explicada
Ver saída de `analisar_c.py` no terminal — cada linha impressa já é a
tradução em palavras da linha correspondente do CSV.

## Números de controle
Ver saída de `analisar_c.py`.

## O que estes dados NÃO permitem concluir
C10 (robustez) não mede concordância de campo — não entra no cálculo
de H1. A concordância de Wilson (campo como unidade) é OTIMISTA — usar
sempre a versão por bootstrap agrupado por captura para decisões,
como pede o protocolo.

## Bugs, limitações e desvios ligados
DESVIO-009 (bug de `.get()` e escopo do ALPN em TLS 1.3 no comparador
de C06) e LIM-002 (ALPN não observável em TLS 1.3 por captura passiva).
