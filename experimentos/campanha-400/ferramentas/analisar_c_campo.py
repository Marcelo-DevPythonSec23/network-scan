"""Lê as capturas de C01-C06 já existentes em
01_dados_brutos/C_confiabilidade/entradas_c/ (regeneráveis por semente, não
apagadas pelo executor) e escreve
02_dados_analisados/C_concordancia_campo.csv — concordância NEXUS x TShark
por FAMÍLIA e CAMPO individual (não só por família, como em
C_concordancia_familia.csv), para o heatmap "protocolo x campo".

Não regenera tráfego nem roda `unshare` — só relê os arquivos pcap já
gravados com TShark e o NEXUS, o que não precisa de privilégio nenhum.
Por isso não depende da autorização pendente sobre C06 (que é sobre os
números JÁ OFICIAIS de C.csv, não sobre reler as mesmas capturas de um
jeito mais granular).

    python3 analisar_c_campo.py
"""

from __future__ import annotations

import csv
import json
import sys
from collections import defaultdict
from pathlib import Path

RAIZ_CAMPANHA = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import comparador_c as comparador  # noqa: E402
import estatistica as est  # noqa: E402

BRUTOS = RAIZ_CAMPANHA / "01_dados_brutos" / "C_confiabilidade"
ENTRADAS = BRUTOS / "entradas_c"
ANALISADOS = RAIZ_CAMPANHA / "02_dados_analisados"

FAMILIAS_COM_CAMPO_NOMEADO = ("C01", "C02", "C03", "C04", "C05", "C06")

CONTEXTO = """# Contexto: C_concordancia_campo.csv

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
"""


def carregar_familia_por_id() -> dict[str, str]:
    with open(RAIZ_CAMPANHA / "00_protocolo" / "plano_execucao.csv", newline="", encoding="utf-8") as arquivo:
        linhas = list(csv.DictReader(arquivo))
    return {linha["id_teste"]: json.loads(linha["condicao"])["familia"]
           for linha in linhas if linha["campanha"] == "C"}


def main() -> None:
    familia_por_id = carregar_familia_por_id()
    agregados: dict[tuple[str, str], dict[str, int]] = defaultdict(lambda: {"comparados": 0, "concordantes": 0})
    capturas_por_familia: dict[str, int] = defaultdict(int)

    pcaps = sorted(ENTRADAS.glob("C-*.pcap"))
    print(f"{len(pcaps)} capturas encontradas em {ENTRADAS}")
    processadas, ignoradas = 0, 0
    for pcap in pcaps:
        id_teste = pcap.stem
        familia = familia_por_id.get(id_teste)
        if familia not in FAMILIAS_COM_CAMPO_NOMEADO:
            ignoradas += 1
            continue
        verdade_arquivo = pcap.with_suffix(pcap.suffix + ".json")
        if not verdade_arquivo.is_file():
            ignoradas += 1
            continue
        verdade = json.loads(verdade_arquivo.read_text())
        try:
            resumo, _itens = comparador.COMPARADORES[familia](pcap, verdade)
        except Exception as exc:  # noqa: BLE001
            print(f"  aviso: {id_teste} ({familia}) falhou ao reler: {exc}")
            ignoradas += 1
            continue
        for campo, contagem in resumo.get("campos_agregados", {}).items():
            chave = (familia, campo)
            agregados[chave]["comparados"] += contagem["comparados"]
            agregados[chave]["concordantes"] += contagem["concordantes"]
        capturas_por_familia[familia] += 1
        processadas += 1
        if processadas % 40 == 0:
            print(f"  {processadas} capturas processadas...")

    saida = []
    for (familia, campo), contagem in sorted(agregados.items()):
        comparados, concordantes = contagem["comparados"], contagem["concordantes"]
        if comparados == 0:
            concordancia, ic = "indefinido", (None, None)
        else:
            concordancia = concordantes / comparados
            ic = est.wilson_ic(concordantes, comparados) or (None, None)
        saida.append({
            "familia": familia, "campo": campo, "n_capturas": capturas_por_familia[familia],
            "comparados": comparados, "concordantes": concordantes, "concordancia": concordancia,
            "ic95_lo": ic[0] if ic[0] is not None else "", "ic95_hi": ic[1] if ic[1] is not None else "",
        })

    ANALISADOS.mkdir(parents=True, exist_ok=True)
    caminho = ANALISADOS / "C_concordancia_campo.csv"
    with open(caminho, "w", newline="", encoding="utf-8") as arquivo:
        escritor = csv.DictWriter(arquivo, fieldnames=list(saida[0].keys()))
        escritor.writeheader()
        escritor.writerows(saida)
    (ANALISADOS / "C_concordancia_campo.csv.contexto.md").write_text(CONTEXTO, encoding="utf-8")
    print(f"\nprocessadas={processadas} ignoradas={ignoradas}")
    print(f"C_concordancia_campo.csv: {len(saida)} linhas (família x campo)")


if __name__ == "__main__":
    main()
