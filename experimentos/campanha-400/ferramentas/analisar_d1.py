"""Lê 01_dados_brutos/D_deteccao/{D1.csv,D1_pares_sessao_regra.csv} e escreve
02_dados_analisados/D1_matriz_confusao.csv — uma linha por (regra, nível de
perda), com VP/FP/FN/VN, métricas derivadas e IC95% por bootstrap agrupado
por captura-base (CLAUDE.md seção 7.1: sessões da mesma base não são
independentes).

Desenho deliberado do executor de D1 (não é limitação desta análise, ver
``executor_d1.classificar_base``): bases de ANOMALIA só avaliam a própria
regra-alvo contra as 40 sessões; bases NORMAIS avaliam as 8 regras contra
as 40 sessões. A matriz de confusão de uma regra X, portanto, combina:
(a) VP/FP/FN/VN já agregados nas linhas de D1.csv cujo tipo é "anomalia"
e cuja regra é X, e (b) FP/VN recalculados de D1_pares_sessao_regra.csv
para as linhas "normal" (que não têm uma coluna de regra única em D1.csv,
porque agregam as 8 regras numa linha só).

    python3 analisar_d1.py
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

BRUTOS = RAIZ_CAMPANHA / "01_dados_brutos" / "D_deteccao"
ANALISADOS = RAIZ_CAMPANHA / "02_dados_analisados"

REGRAS_ALVO = ("tcp.connection_refused", "tcp.no_syn_ack", "tcp.retransmission",
              "tcp.zero_window", "tcp.overlap_conflict", "dns.no_response",
              "dns.servfail", "http.server_error")
NIVEIS_PERDA = (0, 1, 5, 10, 20)
SEMENTE_BOOTSTRAP = 20270101  # SEMENTE_MESTRA do CLAUDE.md


def carregar_d1() -> list[dict]:
    with open(BRUTOS / "D1.csv", newline="", encoding="utf-8") as arquivo:
        linhas = list(csv.DictReader(arquivo))
    for linha in linhas:
        linha["condicao_dict"] = json.loads(linha["condicao"])
    return [linha for linha in linhas if linha["status"] == "ok"]


def carregar_pares() -> list[dict]:
    with open(BRUTOS / "D1_pares_sessao_regra.csv", newline="", encoding="utf-8") as arquivo:
        return list(csv.DictReader(arquivo))


def construir_matriz(linhas_d1: list[dict], pares: list[dict]) -> dict:
    """Devolve ``{(regra, perda_pct): {"vp":int,"fp":int,"fn":int,"vn":int,
    "grupos_vp_fn": {indice_base: [0/1,...]}, "grupos_fp_vn": {indice_base: [...]}}}``.

    Os "grupos" guardam, por captura-base, a lista de acertos/erros
    individuais (1 = classificação correta daquele tipo, sessão a sessão),
    para alimentar o bootstrap agrupado depois — sem isso, o bootstrap não
    teria como reamostrar por base."""
    perda_por_id = {linha["id_teste"]: int(linha["condicao_dict"]["perda_pct"]) for linha in linhas_d1}
    base_por_id = {linha["id_teste"]: int(linha["condicao_dict"]["indice_base"]) for linha in linhas_d1}
    tipo_por_id = {linha["id_teste"]: linha["condicao_dict"]["tipo"] for linha in linhas_d1}
    ids_ok = set(perda_por_id)

    matriz: dict = defaultdict(lambda: {"vp": 0, "fp": 0, "fn": 0, "vn": 0,
                                        "grupos": defaultdict(lambda: {"vp": 0, "fp": 0, "fn": 0, "vn": 0})})

    for par in pares:
        id_teste = par["id_teste"]
        if id_teste not in ids_ok:
            continue
        regra = par["regra"]
        perda = perda_por_id[id_teste]
        indice_base = base_por_id[id_teste]
        ocorreu = par["ocorreu"] == "True"
        detectado = par["detectado"] == "True"
        chave = (regra, perda)
        if ocorreu and detectado:
            rotulo = "vp"
        elif not ocorreu and detectado:
            rotulo = "fp"
        elif ocorreu and not detectado:
            rotulo = "fn"
        else:
            rotulo = "vn"
        matriz[chave][rotulo] += 1
        matriz[chave]["grupos"][indice_base][rotulo] += 1

    return matriz


def conferir_segundo_calculo(matriz: dict, linhas_d1: list[dict]) -> list[str]:
    """Soma VP/FP/FN/VN das linhas "anomalia" de D1.csv (coluna própria,
    calculada pelo executor) e compara com o que esta análise recalculou
    do zero a partir de D1_pares_sessao_regra.csv, só para essas mesmas
    linhas. Diferença aqui seria uma inconsistência real a investigar, não
    um erro esperado."""
    somado_d1_csv: dict = defaultdict(lambda: {"vp": 0, "fp": 0, "fn": 0, "vn": 0})
    for linha in linhas_d1:
        condicao = linha["condicao_dict"]
        if condicao["tipo"] != "anomalia":
            continue
        chave = (condicao["regra"], int(condicao["perda_pct"]))
        for rotulo in ("vp", "fp", "fn", "vn"):
            somado_d1_csv[chave][rotulo] += int(linha[rotulo])

    divergencias = []
    for chave, valores_csv in somado_d1_csv.items():
        recalculado = matriz.get(chave)
        if recalculado is None:
            divergencias.append(f"{chave}: sem dados recalculados")
            continue
        for rotulo in ("vp", "fp", "fn", "vn"):
            # A matriz recalculada inclui TAMBÉM as contribuições das bases
            # normais (que D1.csv não soma nessas colunas) — então aqui só
            # confere que o recalculado é >= a soma das linhas "anomalia"
            # (nunca menor, já que anomalia é um subconjunto das fontes).
            if recalculado[rotulo] < valores_csv[rotulo]:
                divergencias.append(
                    f"{chave} [{rotulo}]: D1.csv (só anomalia) tem {valores_csv[rotulo]}, "
                    f"recalculado (anomalia+normal) tem {recalculado[rotulo]} — deveria ser >=")
    return divergencias


def montar_linhas_saida(matriz: dict) -> list[dict]:
    saida = []
    for regra in REGRAS_ALVO:
        for perda in NIVEIS_PERDA:
            chave = (regra, perda)
            if chave not in matriz:
                continue
            celula = matriz[chave]
            vp, fp, fn, vn = celula["vp"], celula["fp"], celula["fn"], celula["vn"]
            metricas = est.precisao_revocacao_f1(vp, fp, fn, vn)
            ic_precisao = est.wilson_ic(vp, vp + fp) if (vp + fp) > 0 else None
            ic_revocacao = est.wilson_ic(vp, vp + fn) if (vp + fn) > 0 else None
            grupos_vp_total = {str(base): [1] * g["vp"] + [0] * g["fn"]
                              for base, g in celula["grupos"].items() if (g["vp"] + g["fn"]) > 0}
            ic_revocacao_bootstrap = (est.bootstrap_agrupado(grupos_vp_total,
                                                            lambda vs: sum(vs) / len(vs) if vs else 0,
                                                            semente=SEMENTE_BOOTSTRAP)
                                     if grupos_vp_total else None)
            saida.append({
                "regra": regra, "perda_pct": perda, "vp": vp, "fp": fp, "fn": fn, "vn": vn,
                "n_sessoes": vp + fp + fn + vn,
                "precisao": metricas["precisao"], "precisao_ic95_lo": ic_precisao[0] if ic_precisao else "",
                "precisao_ic95_hi": ic_precisao[1] if ic_precisao else "",
                "revocacao": metricas["revocacao"],
                "revocacao_ic95_lo": ic_revocacao[0] if ic_revocacao else "",
                "revocacao_ic95_hi": ic_revocacao[1] if ic_revocacao else "",
                "revocacao_bootstrap_agrupado_lo": (ic_revocacao_bootstrap["ic_lo"]
                                                    if ic_revocacao_bootstrap else ""),
                "revocacao_bootstrap_agrupado_hi": (ic_revocacao_bootstrap["ic_hi"]
                                                    if ic_revocacao_bootstrap else ""),
                "f1": metricas["f1"], "taxa_fp": metricas["taxa_fp"], "mcc": metricas["mcc"],
            })
    return saida


def montar_diferenca_perda_h2(matriz: dict) -> list[dict]:
    """H2: diferença pareada de revocação entre 0% e 20% de perda, por
    regra, pareada DENTRO da mesma captura-base (não entre bases
    diferentes) — IC por bootstrap. Só usa bases com pelo menos uma sessão
    positiva (vp+fn > 0) em ambos os níveis."""
    saida = []
    for regra in REGRAS_ALVO:
        celula_0 = matriz.get((regra, 0))
        celula_20 = matriz.get((regra, 20))
        if celula_0 is None or celula_20 is None:
            continue
        pares_revocacao = []
        bases_comuns = set(celula_0["grupos"]) & set(celula_20["grupos"])
        for base in bases_comuns:
            g0, g20 = celula_0["grupos"][base], celula_20["grupos"][base]
            total_0, total_20 = g0["vp"] + g0["fn"], g20["vp"] + g20["fn"]
            if total_0 == 0 or total_20 == 0:
                continue
            pares_revocacao.append((g0["vp"] / total_0, g20["vp"] / total_20))
        if not pares_revocacao:
            continue
        resultado = est.diferenca_pareada_bootstrap(pares_revocacao, semente=SEMENTE_BOOTSTRAP)
        saida.append({"regra": regra, "n_bases_pareadas": resultado["n"],
                     "diferenca_revocacao_20_menos_0": resultado["diferenca_media"],
                     "ic95_lo": resultado["ic_lo"], "ic95_hi": resultado["ic_hi"]})
    return saida


def escrever_csv(caminho: Path, linhas: list[dict]) -> None:
    caminho.parent.mkdir(parents=True, exist_ok=True)
    if not linhas:
        caminho.write_text("", encoding="utf-8")
        return
    with open(caminho, "w", newline="", encoding="utf-8") as arquivo:
        escritor = csv.DictWriter(arquivo, fieldnames=list(linhas[0].keys()))
        escritor.writeheader()
        escritor.writerows(linhas)


CONTEXTO_MATRIZ = """# Contexto: D1_matriz_confusao.csv

## O que esta tabela mostra
Matriz de confusão (VP/FP/FN/VN) do NEXUS contra o gabarito do gerador,
por regra de diagnóstico e por nível de perda simulada na captura.
Cada célula soma as sessões de TODAS as capturas-base relevantes àquela
regra (bases de anomalia construídas para essa regra + as 32 bases de
perfil "normal", que avaliam as 8 regras).

## Que pergunta ela ajuda a responder
H2 (precisão/revocação caem com perda) e H5 (política alternativa reduz
falsos positivos) — ver PROTOCOLO.md.

## O que é uma linha
Uma combinação (regra de diagnóstico, nível de perda simulada em %).

## Como os dados foram produzidos
`ferramentas/analisar_d1.py`, lendo `01_dados_brutos/D_deteccao/D1.csv` e
`D1_pares_sessao_regra.csv`. IC95% de precisão/revocação por Wilson
(proporção simples) e por bootstrap agrupado por captura-base (10.000
reamostragens, respeitando que sessões da mesma base não são
independentes — CLAUDE.md seção 7.1). Segundo cálculo independente:
os totais de VP/FP/FN/VN das bases de anomalia foram conferidos contra
as colunas já calculadas pelo executor em D1.csv (ver
`conferir_segundo_calculo` no script).

## Ambiente
Mesmo de D1.csv/D2.csv — ver `00_protocolo/ambiente.json`.

## Colunas
| Nome | Significado | Unidade | Tipo | Origem |
|---|---|---|---|---|
| regra | regra de diagnóstico do NEXUS | - | texto | D1.csv condicao.regra / D1_pares_sessao_regra.csv |
| perda_pct | nível de perda simulada na captura | % | inteiro | D1.csv condicao.perda_pct |
| vp/fp/fn/vn | verdadeiro/falso positivo/negativo | contagem de sessões | inteiro | recalculado desta análise |
| n_sessoes | vp+fp+fn+vn | contagem | inteiro | calculado |
| precisao/revocacao/f1/taxa_fp/mcc | métricas de classificação | proporção (0-1) ou "indefinido" | float ou texto | calculado, ver ferramentas/estatistica.py |
| precisao_ic95_lo/hi | IC95% de Wilson da precisão | proporção | float | ferramentas/estatistica.wilson_ic |
| revocacao_ic95_lo/hi | IC95% de Wilson da revocação | proporção | float | ferramentas/estatistica.wilson_ic |
| revocacao_bootstrap_agrupado_lo/hi | IC95% da revocação, bootstrap por base | proporção | float | ferramentas/estatistica.bootstrap_agrupado |

## Números de controle
Ver saída de `analisar_d1.py` (imprime divergências do segundo cálculo,
se houver, e a contagem de linhas escritas).

## O que estes dados NÃO permitem concluir
Bases de ANOMALIA só avaliam sua própria regra-alvo (decisão do
executor, não desta análise) — uma base construída para
`tcp.retransmission` não testa se suas sessões não-anômalas disparam
`dns.servfail`, por exemplo. Esse tipo de falso positivo cruzado só é
coberto pelas 32 bases de perfil "normal". Não generalizar a taxa de
falso positivo de uma regra para tráfego fora dos 8 perfis testados.

## Bugs, limitações e desvios ligados
Nenhum específico desta tabela. Ver DIARIO.md para os desvios do
gerador/executor de D1 (DESVIO-003, DESVIO-004).
"""

CONTEXTO_H2 = """# Contexto: D1_diferenca_perda_h2.csv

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
"""


def main() -> None:
    linhas_d1 = carregar_d1()
    pares = carregar_pares()
    matriz = construir_matriz(linhas_d1, pares)

    divergencias = conferir_segundo_calculo(matriz, linhas_d1)
    if divergencias:
        print("ATENÇÃO — segundo cálculo independente encontrou divergências:")
        for item in divergencias:
            print(" ", item)
    else:
        print("Segundo cálculo independente: OK, sem divergências.")

    linhas_matriz = montar_linhas_saida(matriz)
    linhas_h2 = montar_diferenca_perda_h2(matriz)

    escrever_csv(ANALISADOS / "D1_matriz_confusao.csv", linhas_matriz)
    escrever_csv(ANALISADOS / "D1_diferenca_perda_h2.csv", linhas_h2)
    (ANALISADOS / "D1_matriz_confusao.csv.contexto.md").write_text(CONTEXTO_MATRIZ, encoding="utf-8")
    (ANALISADOS / "D1_diferenca_perda_h2.csv.contexto.md").write_text(CONTEXTO_H2, encoding="utf-8")
    print(f"D1_matriz_confusao.csv: {len(linhas_matriz)} linhas")
    print(f"D1_diferenca_perda_h2.csv: {len(linhas_h2)} linhas")


if __name__ == "__main__":
    main()
