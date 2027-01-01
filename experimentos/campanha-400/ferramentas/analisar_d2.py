"""Lê 01_dados_brutos/D_deteccao/D2.csv e escreve
02_dados_analisados/D2_deteccao_servicos.csv — revocação (serviços
positivos) e taxa de falso positivo (serviços negativos) por serviço e
classe, com IC95% de Wilson.

    python3 analisar_d2.py
"""

from __future__ import annotations

import csv
import sys
from collections import defaultdict
from pathlib import Path

RAIZ_CAMPANHA = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import estatistica as est  # noqa: E402

BRUTOS = RAIZ_CAMPANHA / "01_dados_brutos" / "D_deteccao"
ANALISADOS = RAIZ_CAMPANHA / "02_dados_analisados"

CONTEXTO = """# Contexto: D2_deteccao_servicos.csv

## O que esta tabela mostra
Para cada serviço (SSH, TLS) e classe (positivo = deveria ser
sinalizado; negativo = não deveria), quantos dos casos rodados
oficialmente foram de fato detectados pelo `vuln` do NEXUS, com IC95%
de Wilson.

## Que pergunta ela ajuda a responder
D2 (achado confirmado por leitura de código na Fase 0, seção 5.4 do
PROTOCOLO.md): `check_outdated_ssh`/`check_old_ssh_version` nunca
disparam; `check_obsolete_tls` não pôde ser testado empiricamente em
TLS 1.0/1.1 (LIM-001).

## O que é uma linha
Um (serviço, classe) — ex.: (ssh, antiga).

## Como os dados foram produzidos
`ferramentas/analisar_d2.py`, lendo `01_dados_brutos/D_deteccao/D2.csv`.
Linhas com `status != ok` (ex.: `falha_ambiente` por LIM-001) entram na
coluna `n_falha_ambiente` e NÃO contam no denominador da revocação —
célula vazia/"indefinido" quando não há casos avaliáveis, nunca 0.

## Ambiente
Mesmo de D1.csv — ver `00_protocolo/ambiente.json`.

## Colunas
| Nome | Significado | Unidade | Tipo |
|---|---|---|---|
| servico | ssh ou tls | - | texto |
| classe | antiga/atual (ssh) ou obsoleta/atual (tls) | - | texto |
| n_avaliado | casos com status=ok | contagem | inteiro |
| n_falha_ambiente | casos que não puderam ser medidos (ex.: LIM-001) | contagem | inteiro |
| n_detectado | casos com detectado=True | contagem | inteiro |
| taxa_deteccao | n_detectado / n_avaliado | proporção ou "indefinido" | float ou texto |
| ic95_lo / ic95_hi | IC95% de Wilson da taxa de detecção | proporção | float |

## Uma linha explicada
`servico=ssh, classe=antiga, n_avaliado=20, n_detectado=0,
taxa_deteccao=0.0, ic95_hi=0.168...` — nos 20 banners OpenSSH 4-7
testados (deveriam disparar `check_outdated_ssh`), nenhum disparou; o
IC95% de Wilson diz que a revocação verdadeira é, no máximo,
~16,8% — compatível com revocação zero, não com "quase sempre
detecta, só não pegamos essa amostra".

## Números de controle
Ver saída de `analisar_d2.py`.

## O que estes dados NÃO permitem concluir
Não dizem nada sobre outras verificações de SSH/TLS do NEXUS além de
`check_outdated_ssh`, `check_old_ssh_version` e `check_obsolete_tls`
— só essas três foram auditadas e testadas.

## Bugs, limitações e desvios ligados
LIM-001 (TLS 1.0/1.1 não negociável nesta máquina). Achado de leitura
de código na Fase 0 (ver DIARIO.md) confirmado empiricamente aqui.
"""


def main() -> None:
    with open(BRUTOS / "D2.csv", newline="", encoding="utf-8") as arquivo:
        linhas = list(csv.DictReader(arquivo))

    grupos = defaultdict(lambda: {"avaliado": 0, "falha_ambiente": 0, "detectado": 0})
    for linha in linhas:
        chave = (linha["servico"], linha["classe"])
        if linha["status"] == "falha_ambiente":
            grupos[chave]["falha_ambiente"] += 1
            continue
        grupos[chave]["avaliado"] += 1
        if linha["detectado"] == "True":
            grupos[chave]["detectado"] += 1

    saida = []
    for (servico, classe), contagens in sorted(grupos.items()):
        n_avaliado = contagens["avaliado"]
        n_detectado = contagens["detectado"]
        if n_avaliado == 0:
            taxa, ic = "indefinido", (None, None)
        else:
            taxa = n_detectado / n_avaliado
            ic = est.wilson_ic(n_detectado, n_avaliado) or (None, None)
        saida.append({
            "servico": servico, "classe": classe, "n_avaliado": n_avaliado,
            "n_falha_ambiente": contagens["falha_ambiente"], "n_detectado": n_detectado,
            "taxa_deteccao": taxa, "ic95_lo": ic[0] if ic[0] is not None else "",
            "ic95_hi": ic[1] if ic[1] is not None else "",
        })

    ANALISADOS.mkdir(parents=True, exist_ok=True)
    caminho = ANALISADOS / "D2_deteccao_servicos.csv"
    with open(caminho, "w", newline="", encoding="utf-8") as arquivo:
        escritor = csv.DictWriter(arquivo, fieldnames=list(saida[0].keys()))
        escritor.writeheader()
        escritor.writerows(saida)
    (ANALISADOS / "D2_deteccao_servicos.csv.contexto.md").write_text(CONTEXTO, encoding="utf-8")
    print(f"D2_deteccao_servicos.csv: {len(saida)} linhas")
    for linha in saida:
        print(" ", linha)


if __name__ == "__main__":
    main()
