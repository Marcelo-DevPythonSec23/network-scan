"""Lê 01_dados_brutos/C_confiabilidade/C.csv e escreve
02_dados_analisados/C_concordancia_familia.csv — concordância NEXUS x
TShark x verdade do gerador, por família, com IC95% de Wilson e por
bootstrap agrupado por captura (cada captura contribui vários campos
comparados, que não são independentes entre si — CLAUDE.md seção 7.1).

C10 fica de fora do denominador de concordância (mede só ausência de
travamento/exceção, não concordância de campo — PROTOCOLO.md seção 3.3).

    python3 analisar_c.py
"""

from __future__ import annotations

import csv
import sys
from collections import defaultdict
from pathlib import Path

RAIZ_CAMPANHA = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import estatistica as est  # noqa: E402

BRUTOS = RAIZ_CAMPANHA / "01_dados_brutos" / "C_confiabilidade"
ANALISADOS = RAIZ_CAMPANHA / "02_dados_analisados"
SEMENTE_BOOTSTRAP = 20270101

CONTEXTO_FAMILIA = """# Contexto: C_concordancia_familia.csv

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
"""


def main() -> None:
    with open(BRUTOS / "C.csv", newline="", encoding="utf-8") as arquivo:
        linhas = list(csv.DictReader(arquivo))

    por_familia = defaultdict(list)
    for linha in linhas:
        por_familia[linha["familia"]].append(linha)

    saida = []
    for familia in sorted(por_familia):
        capturas = por_familia[familia]
        ok = [linha for linha in capturas if linha["status"] == "ok"]
        falhas = [linha for linha in capturas if linha["status"] != "ok"]

        grupos_campo: dict[str, list[int]] = {}
        comparados_total, concordantes_total = 0, 0
        sha_ok_total, sha_total_total = 0, 0
        determinismos = []
        for linha in ok:
            comparados = int(linha["campos_comparados"]) if linha["campos_comparados"] else 0
            concordantes = int(linha["campos_concordantes"]) if linha["campos_concordantes"] else 0
            comparados_total += comparados
            concordantes_total += concordantes
            if comparados:
                grupos_campo[linha["id_teste"]] = [1] * concordantes + [0] * (comparados - concordantes)
            if linha["integridade_sha256_total"]:
                sha_total_total += int(linha["integridade_sha256_total"])
                sha_ok_total += int(linha["integridade_sha256_ok"])
            if linha["determinismo_ok"] in ("True", "False"):
                determinismos.append(linha["determinismo_ok"] == "True")

        if familia == "C10":
            concordancia, ic_wilson, ic_bootstrap = "indefinido (C10 fora de H1)", ("", ""), ("", "")
        elif comparados_total == 0:
            concordancia, ic_wilson, ic_bootstrap = "indefinido", ("", ""), ("", "")
        else:
            concordancia = concordantes_total / comparados_total
            ic_w = est.wilson_ic(concordantes_total, comparados_total)
            ic_wilson = ic_w if ic_w else ("", "")
            bootstrap = est.bootstrap_agrupado(grupos_campo, lambda vs: sum(vs) / len(vs) if vs else 0,
                                               semente=SEMENTE_BOOTSTRAP)
            ic_bootstrap = (bootstrap["ic_lo"], bootstrap["ic_hi"])

        linha_saida = {
            "familia": familia, "n_capturas": len(ok), "n_capturas_falha": len(falhas),
            "campos_comparados_total": comparados_total, "campos_concordantes_total": concordantes_total,
            "concordancia": concordancia,
            "concordancia_wilson_lo": ic_wilson[0], "concordancia_wilson_hi": ic_wilson[1],
            "concordancia_bootstrap_lo": ic_bootstrap[0], "concordancia_bootstrap_hi": ic_bootstrap[1],
            "integridade_sha256_taxa": (sha_ok_total / sha_total_total) if sha_total_total else "",
            "determinismo_taxa": (sum(determinismos) / len(determinismos)) if determinismos else "",
        }
        saida.append(linha_saida)

    ANALISADOS.mkdir(parents=True, exist_ok=True)
    caminho = ANALISADOS / "C_concordancia_familia.csv"
    with open(caminho, "w", newline="", encoding="utf-8") as arquivo:
        escritor = csv.DictWriter(arquivo, fieldnames=list(saida[0].keys()))
        escritor.writeheader()
        escritor.writerows(saida)
    (ANALISADOS / "C_concordancia_familia.csv.contexto.md").write_text(CONTEXTO_FAMILIA, encoding="utf-8")
    print(f"C_concordancia_familia.csv: {len(saida)} linhas")
    for linha in saida:
        print(" ", linha)


if __name__ == "__main__":
    main()
