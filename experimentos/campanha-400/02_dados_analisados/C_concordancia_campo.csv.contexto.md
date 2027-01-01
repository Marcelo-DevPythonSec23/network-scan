# Contexto: C_concordancia_campo.csv

## O que esta tabela mostra
Concordância entre NEXUS e TShark por família E por campo individual
(ex.: `ip.ttl`, `tcp.seq_raw`, `tls.handshake.version`) — granularidade
mais fina que `C_concordancia_familia.csv`, que só soma por família.

## Que pergunta ela ajuda a responder
H1, na granularidade de campo: "em qual campo específico, se algum, a
concordância cai?" — útil para apontar exatamente onde investigar antes
de generalizar "o NEXUS diverge do TShark".

## O que é uma linha
Uma combinação (família, campo).

## Como os dados foram produzidos
`ferramentas/analisar_c_campo.py` — relê as capturas de C01-C06 já
salvas em `01_dados_brutos/C_confiabilidade/entradas_c/` (geradas pelo
`executor_c.py` original, reaproveitadas aqui sem regerar tráfego) com
uma versão do comparador que agora também soma concordância por campo
individual, não só o agregado por captura. `entradas_c/` não é
versionado no git (só semente+comando+SHA-256, por protocolo), mas
continua no disco local entre execuções.

## Ambiente
Mesmo de C.csv — ver `00_protocolo/ambiente.json`.

## Colunas
| Nome | Significado | Unidade | Tipo |
|---|---|---|---|
| familia | C01 a C06 (C07-C10 não têm campo nomeado individual, ficam de fora) | - | texto |
| campo | nome do campo comparado (ex.: ip.ttl, tls.handshake.version) | - | texto |
| n_capturas | quantas capturas contribuíram | contagem | inteiro |
| comparados | total de comparações desse campo nessa família | contagem | inteiro |
| concordantes | total que concordou | contagem | inteiro |
| concordancia | concordantes/comparados | proporção ou "indefinido" | float ou texto |
| ic95_lo / ic95_hi | IC95% de Wilson | proporção | float |

## Números de controle
Ver saída de `analisar_c_campo.py`.

## O que estes dados NÃO permitem concluir
Cada campo aqui é tratado como independente entre capturas diferentes
(Wilson simples) — para uma conclusão mais rigorosa por captura, usar
o bootstrap agrupado já calculado em `C_concordancia_familia.csv`.

## Bugs, limitações e desvios ligados
LIM-002 (ALPN em TLS 1.3 já excluído do cálculo, ver comparador_c.py).
