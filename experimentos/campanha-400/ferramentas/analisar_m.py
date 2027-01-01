"""Lê 01_dados_brutos/M_memoria/M.csv (ou, se ainda não existir a coleta
oficial, o piloto em 01_dados_brutos/extras/piloto_m/M.csv — só para poder
testar este script antes da Fase 3) e escreve
02_dados_analisados/M1_memoria_por_cenario.csv,
M2_memoria_por_taxa.csv e M_h3_pico_maximo.csv.

H3: "a memória na captura ao vivo fica abaixo de Y_MEMORIA (512 MiB),
mesmo com taxa crescente" — critério: o MAIOR rss_pico_bytes de TODAS as
execuções ao vivo (M2) da campanha tem de ficar abaixo do limite. Usa só
M2 (M1 é leitura de arquivo, não captura ao vivo — fora do escopo de H3).

    python3 analisar_m.py
"""

from __future__ import annotations

import csv
import json
import sys
from collections import defaultdict
from pathlib import Path

RAIZ_CAMPANHA = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import estatistica as est  # noqa: E402

BRUTOS = RAIZ_CAMPANHA / "01_dados_brutos" / "M_memoria"
PILOTO = RAIZ_CAMPANHA / "01_dados_brutos" / "extras" / "piloto_m"
ANALISADOS = RAIZ_CAMPANHA / "02_dados_analisados"
Y_MEMORIA_BYTES = 512 * 1024 * 1024  # CLAUDE.md seção 0


def escolher_fonte() -> tuple[Path, bool]:
    """Usa a coleta oficial se existir; senão cai para o piloto (e avisa
    que os números são só do piloto, não da campanha completa)."""
    if (BRUTOS / "M.csv").is_file():
        return BRUTOS / "M.csv", False
    if (PILOTO / "M.csv").is_file():
        return PILOTO / "M.csv", True
    raise SystemExit("nem M.csv oficial nem piloto encontrados — rode o executor primeiro")


def carregar(caminho: Path) -> list[dict]:
    with open(caminho, newline="", encoding="utf-8") as arquivo:
        linhas = list(csv.DictReader(arquivo))
    for linha in linhas:
        linha["condicao_dict"] = json.loads(linha["condicao"])
    return [linha for linha in linhas if linha["status"] == "ok"]


def escrever_csv(caminho: Path, linhas: list[dict]) -> None:
    caminho.parent.mkdir(parents=True, exist_ok=True)
    if not linhas:
        caminho.write_text("", encoding="utf-8")
        return
    with open(caminho, "w", newline="", encoding="utf-8") as arquivo:
        escritor = csv.DictWriter(arquivo, fieldnames=list(linhas[0].keys()))
        escritor.writeheader()
        escritor.writerows(linhas)


def analisar_m1(linhas: list[dict]) -> list[dict]:
    grupos = defaultdict(list)
    for linha in linhas:
        c = linha["condicao_dict"]
        if c.get("subcampanha") != "M1":
            continue
        chave = (c["cenario"], c["tamanho"], c["modo"])
        if linha["rss_pico_bytes"]:
            grupos[chave].append(int(linha["rss_pico_bytes"]))

    saida = []
    for (cenario, tamanho, modo), valores in sorted(grupos.items()):
        mib = [v / 1024 / 1024 for v in valores]
        resumo = est.resumo_numerico(mib)
        saida.append({"cenario": cenario, "tamanho": tamanho, "modo": modo, **resumo.como_dict()})
    return saida


def analisar_m2(linhas: list[dict]) -> tuple[list[dict], dict]:
    grupos = defaultdict(list)
    todos_picos = []
    for linha in linhas:
        c = linha["condicao_dict"]
        if c.get("subcampanha") != "M2":
            continue
        if not linha["rss_pico_bytes"]:
            continue
        pico = int(linha["rss_pico_bytes"])
        chave = (c["taxa_pps"], c["cenario"])
        grupos[chave].append(pico)
        todos_picos.append((linha["id_teste"], pico))

    saida = []
    for (taxa, cenario), valores in sorted(grupos.items()):
        mib = [v / 1024 / 1024 for v in valores]
        resumo = est.resumo_numerico(mib)
        saida.append({"taxa_pps": taxa, "cenario": cenario, **resumo.como_dict()})

    if todos_picos:
        id_maximo, pico_maximo = max(todos_picos, key=lambda par: par[1])
        h3 = {
            "n_execucoes_m2": len(todos_picos),
            "maior_rss_pico_mib": pico_maximo / 1024 / 1024,
            "id_teste_do_maior": id_maximo,
            "y_memoria_mib": Y_MEMORIA_BYTES / 1024 / 1024,
            "h3_sustentada": pico_maximo < Y_MEMORIA_BYTES,
        }
    else:
        h3 = {"n_execucoes_m2": 0, "maior_rss_pico_mib": "", "id_teste_do_maior": "",
             "y_memoria_mib": Y_MEMORIA_BYTES / 1024 / 1024, "h3_sustentada": "indefinido"}
    return saida, h3


CONTEXTO_M1 = """# Contexto: M1_memoria_por_cenario.csv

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
"""

CONTEXTO_M2 = """# Contexto: M2_memoria_por_taxa.csv / M_h3_pico_maximo.csv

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
"""


def main() -> None:
    caminho, eh_piloto = escolher_fonte()
    linhas = carregar(caminho)
    print(f"fonte: {caminho} ({'PILOTO — não é a coleta oficial' if eh_piloto else 'coleta oficial'})")

    m1 = analisar_m1(linhas)
    m2, h3 = analisar_m2(linhas)

    escrever_csv(ANALISADOS / "M1_memoria_por_cenario.csv", m1)
    escrever_csv(ANALISADOS / "M2_memoria_por_taxa.csv", m2)
    escrever_csv(ANALISADOS / "M_h3_pico_maximo.csv", [h3])
    (ANALISADOS / "M1_memoria_por_cenario.csv.contexto.md").write_text(CONTEXTO_M1, encoding="utf-8")
    (ANALISADOS / "M2_memoria_por_taxa.csv.contexto.md").write_text(CONTEXTO_M2, encoding="utf-8")
    (ANALISADOS / "M_h3_pico_maximo.csv.contexto.md").write_text(CONTEXTO_M2, encoding="utf-8")

    print(f"M1_memoria_por_cenario.csv: {len(m1)} linhas")
    print(f"M2_memoria_por_taxa.csv: {len(m2)} linhas")
    print(f"M_h3_pico_maximo.csv: {h3}")
    if eh_piloto:
        print("\nAVISO: estes números vêm do PILOTO (5%), não da coleta oficial. "
             "h3_sustentada aqui é só um alerta preliminar.")


if __name__ == "__main__":
    main()
