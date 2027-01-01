"""Lê 01_dados_brutos/V_velocidade_live/V.csv (ou, na ausência da coleta
oficial, o piloto em 01_dados_brutos/extras/piloto_v/V.csv) e escreve
02_dados_analisados/V_perda_por_taxa.csv e V_h4_maior_taxa_sem_perda.csv.

H4: "a maior taxa sem perda está entre 10.000 e 20.000 pacotes/s no
perfil UDP" — critério: nenhuma execução perder pacotes a 10.000 pps e a
maioria perder a 20.000 pps.

    python3 analisar_v.py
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

BRUTOS = RAIZ_CAMPANHA / "01_dados_brutos" / "V_velocidade_live"
PILOTO = RAIZ_CAMPANHA / "01_dados_brutos" / "extras" / "piloto_v"
ANALISADOS = RAIZ_CAMPANHA / "02_dados_analisados"


def escolher_fonte() -> tuple[Path, bool]:
    if (BRUTOS / "V.csv").is_file():
        return BRUTOS / "V.csv", False
    if (PILOTO / "V.csv").is_file():
        return PILOTO / "V.csv", True
    raise SystemExit("nem V.csv oficial nem piloto encontrados — rode o executor primeiro")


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


def _perda_total(linha: dict) -> int:
    fila = int(linha["loss_fila"]) if linha["loss_fila"] else 0
    kernel = int(linha["loss_kernel"]) if linha["loss_kernel"] else 0
    return fila + kernel


def analisar_perda_por_taxa(linhas: list[dict]) -> list[dict]:
    grupos = defaultdict(list)
    for linha in linhas:
        c = linha["condicao_dict"]
        chave = (c["taxa_pps"], c["perfil"])
        grupos[chave].append(linha)

    saida = []
    for (taxa, perfil), execucoes in sorted(grupos.items()):
        perdas = [_perda_total(l) for l in execucoes]
        enviados = [int(l["enviados"]) for l in execucoes if l["enviados"]]
        perda_pct = [100 * p / e for p, e in zip(perdas, enviados)] if enviados else []
        n_com_perda = sum(1 for p in perdas if p > 0)
        p99_fila = [float(l["latencia_fila_p99_s"]) for l in execucoes if l["latencia_fila_p99_s"]]
        p99_proc = [float(l["latencia_proc_p99_s"]) for l in execucoes if l["latencia_proc_p99_s"]]
        resumo_perda = est.resumo_numerico(perda_pct) if perda_pct else None
        resumo_p99_fila = est.resumo_numerico(p99_fila) if p99_fila else None
        ic_sem_perda = est.wilson_ic(len(execucoes) - n_com_perda, len(execucoes))
        saida.append({
            "taxa_pps": taxa, "perfil": perfil, "n": len(execucoes),
            "n_com_perda": n_com_perda,
            "perda_pct_mediana": resumo_perda.mediana if resumo_perda else "",
            "perda_pct_max": resumo_perda.maximo if resumo_perda else "",
            "proporcao_sem_perda": (len(execucoes) - n_com_perda) / len(execucoes),
            "proporcao_sem_perda_ic95_lo": ic_sem_perda[0] if ic_sem_perda else "",
            "proporcao_sem_perda_ic95_hi": ic_sem_perda[1] if ic_sem_perda else "",
            "latencia_fila_p99_mediana_s": resumo_p99_fila.mediana if resumo_p99_fila else "",
        })
    return saida


def analisar_h4(linhas_perda: list[dict]) -> dict:
    """H4 é especificamente sobre o perfil UDP (CLAUDE.md seção 3.4/H4:
    "no perfil UDP"). Acha a maior taxa com proporcao_sem_perda == 1.0 e
    confere que a maioria das execuções a 20.000 pps tiveram perda."""
    udp = [l for l in linhas_perda if l["perfil"] == "udp"]
    sem_perda_total = sorted((l for l in udp if l["n_com_perda"] == 0), key=lambda l: l["taxa_pps"])
    maior_taxa_sem_perda = sem_perda_total[-1]["taxa_pps"] if sem_perda_total else None

    taxa_10k = next((l for l in udp if l["taxa_pps"] == 10000), None)
    taxa_20k = next((l for l in udp if l["taxa_pps"] == 20000), None)

    criterio_10k = (taxa_10k is not None and taxa_10k["n_com_perda"] == 0)
    criterio_20k = (taxa_20k is not None and taxa_20k["n_com_perda"] > taxa_20k["n"] / 2)

    return {
        "maior_taxa_sem_perda_pps": maior_taxa_sem_perda if maior_taxa_sem_perda is not None else "indefinido",
        "n_10000pps": taxa_10k["n"] if taxa_10k else 0,
        "n_com_perda_10000pps": taxa_10k["n_com_perda"] if taxa_10k else "",
        "criterio_10000pps_sem_perda": criterio_10k,
        "n_20000pps": taxa_20k["n"] if taxa_20k else 0,
        "n_com_perda_20000pps": taxa_20k["n_com_perda"] if taxa_20k else "",
        "criterio_20000pps_maioria_com_perda": criterio_20k,
        "h4_sustentada": criterio_10k and criterio_20k if (taxa_10k and taxa_20k) else "indefinido",
    }


CONTEXTO_PERDA = """# Contexto: V_perda_por_taxa.csv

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
"""

CONTEXTO_H4 = """# Contexto: V_h4_maior_taxa_sem_perda.csv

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
"""


def main() -> None:
    caminho, eh_piloto = escolher_fonte()
    linhas = carregar(caminho)
    print(f"fonte: {caminho} ({'PILOTO — não é a coleta oficial' if eh_piloto else 'coleta oficial'})")

    perda_por_taxa = analisar_perda_por_taxa(linhas)
    h4 = analisar_h4(perda_por_taxa)

    escrever_csv(ANALISADOS / "V_perda_por_taxa.csv", perda_por_taxa)
    escrever_csv(ANALISADOS / "V_h4_maior_taxa_sem_perda.csv", [h4])
    (ANALISADOS / "V_perda_por_taxa.csv.contexto.md").write_text(CONTEXTO_PERDA, encoding="utf-8")
    (ANALISADOS / "V_h4_maior_taxa_sem_perda.csv.contexto.md").write_text(CONTEXTO_H4, encoding="utf-8")

    print(f"V_perda_por_taxa.csv: {len(perda_por_taxa)} linhas")
    print(f"V_h4_maior_taxa_sem_perda.csv: {h4}")
    if eh_piloto:
        print("\nAVISO: estes números vêm do PILOTO (5%), não da coleta oficial.")


if __name__ == "__main__":
    main()
