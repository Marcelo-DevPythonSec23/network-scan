"""Primitivas estatísticas da campanha, em biblioteca padrão pura (sem
pandas/numpy/scipy — mesma filosofia de dependência mínima do próprio
NEXUS). Usadas por todos os scripts que leem ``01_dados_brutos`` e
escrevem ``02_dados_analisados`` (CLAUDE.md, seção 7.1).

Cada função documenta a fórmula usada, para que o ``.contexto.md`` de cada
tabela analisada possa apontar para ela.
"""

from __future__ import annotations

import math
import random
import statistics
from dataclasses import dataclass


@dataclass
class ResumoNumerico:
    n: int
    media: float | None
    mediana: float | None
    q1: float | None
    q3: float | None
    minimo: float | None
    maximo: float | None
    desvio_padrao: float | None
    variancia: float | None
    coeficiente_variacao: float | None
    ic95_mediana_lo: float | None
    ic95_mediana_hi: float | None

    def como_dict(self) -> dict:
        return {
            "n": self.n, "media": self.media, "mediana": self.mediana, "q1": self.q1, "q3": self.q3,
            "minimo": self.minimo, "maximo": self.maximo, "desvio_padrao": self.desvio_padrao,
            "variancia": self.variancia, "coeficiente_variacao": self.coeficiente_variacao,
            "ic95_mediana_lo": self.ic95_mediana_lo, "ic95_mediana_hi": self.ic95_mediana_hi,
        }


def resumo_numerico(valores: list[float], *, semente: int = 0, reamostragens: int = 10000) -> ResumoNumerico:
    """n, média, mediana, quartis, min, max, desvio-padrão amostral,
    variância, coeficiente de variação e IC95% da mediana (por
    bootstrap não paramétrico — não presume distribuição normal).

    Se ``len(valores) < 2``, os campos que exigem dispersão ficam
    ``None`` (não ``0``) — célula vazia é diferente de zero medido."""
    valores = [float(v) for v in valores]
    n = len(valores)
    if n == 0:
        return ResumoNumerico(0, None, None, None, None, None, None, None, None, None, None, None)
    media = statistics.fmean(valores)
    mediana = statistics.median(valores)
    minimo, maximo = min(valores), max(valores)
    if n >= 2:
        quartis = statistics.quantiles(valores, n=4, method="exclusive")
        q1, q3 = quartis[0], quartis[2]
        desvio = statistics.stdev(valores)
        variancia = statistics.variance(valores)
        cv = (desvio / media) if media else None
    else:
        q1 = q3 = desvio = variancia = cv = None
    if n >= 2:
        ic_lo, ic_hi = _bootstrap_ic(valores, statistics.median, semente=semente, reamostragens=reamostragens)
    else:
        ic_lo = ic_hi = None
    return ResumoNumerico(n, media, mediana, q1, q3, minimo, maximo, desvio, variancia, cv, ic_lo, ic_hi)


def _bootstrap_ic(valores: list[float], estatistica_fn, *, semente: int, reamostragens: int,
                  confianca: float = 0.95) -> tuple[float, float]:
    gerador = random.Random(semente)
    n = len(valores)
    replicas = []
    for _ in range(reamostragens):
        amostra = [valores[gerador.randrange(n)] for _ in range(n)]
        replicas.append(estatistica_fn(amostra))
    replicas.sort()
    alfa = 1 - confianca
    indice_lo = max(0, int(reamostragens * (alfa / 2)))
    indice_hi = min(reamostragens - 1, int(reamostragens * (1 - alfa / 2)))
    return replicas[indice_lo], replicas[indice_hi]


def wilson_ic(sucessos: int, total: int, *, confianca: float = 0.95) -> tuple[float, float] | None:
    """Intervalo de Wilson para uma proporção — usar sempre no lugar do
    IC normal ingênuo (que fica mal calibrado perto de 0 ou 1, e pode
    sair de [0,1]). Ver CLAUDE.md seção 7.1: "40 acertos em 40 ainda
    significam 'pelo menos 91,2%', não '100% garantido'"."""
    if total == 0:
        return None
    z = _z_de_confianca(confianca)
    p = sucessos / total
    denominador = 1 + z * z / total
    centro = p + z * z / (2 * total)
    margem = z * math.sqrt((p * (1 - p) + z * z / (4 * total)) / total)
    return ((centro - margem) / denominador, (centro + margem) / denominador)


def _z_de_confianca(confianca: float) -> float:
    # Valores fechados para as confianças usadas na campanha; evita
    # depender de scipy.stats.norm.ppf só para isto.
    tabela = {0.90: 1.6448536269514722, 0.95: 1.959963984540054, 0.99: 2.5758293035489004}
    if confianca not in tabela:
        raise ValueError(f"confiança {confianca} não tabelada; adicione o valor de z correspondente")
    return tabela[confianca]


def bootstrap_agrupado(grupos: dict, estatistica_fn, *, semente: int = 0,
                       reamostragens: int = 10000, confianca: float = 0.95) -> dict:
    """Bootstrap por AGRUPAMENTO — reamostra grupos inteiros (não
    observações individuais), para respeitar dependência dentro do
    grupo (sessões da mesma captura-base em C e D1 não são
    independentes; CLAUDE.md seção 7.1).

    ``grupos``: ``{chave_do_grupo: [valores...]}``.
    ``estatistica_fn``: recebe a lista ACHATADA de valores de uma
    reamostragem de grupos e devolve um número.

    Grupos com muitos valores cada (ex.: milhares de campos comparados
    por captura) tornariam o "achatamento" ingênuo O(reamostragens ×
    total_de_valores) — lento demais. Por isso, quando todo grupo só
    contém 0 e 1 (o caso de concordância/discordância booleana, o mais
    comum nesta campanha), cada grupo é resumido para
    ``(soma, contagem)`` e a reamostragem soma essas tuplas em vez de
    reconstruir listas inteiras — sem perder o reamostrar por grupo."""
    chaves = list(grupos.keys())
    n_grupos = len(chaves)
    if n_grupos == 0:
        return {"observado": None, "ic_lo": None, "ic_hi": None, "n_grupos": 0}

    todos_booleanos = all(set(grupos[chave]) <= {0, 1} for chave in chaves)
    gerador = random.Random(semente)
    replicas = []

    if todos_booleanos:
        somas = {chave: (sum(grupos[chave]), len(grupos[chave])) for chave in chaves}
        soma_total, contagem_total = 0, 0
        for soma, contagem in somas.values():
            soma_total += soma
            contagem_total += contagem
        observado = (soma_total / contagem_total) if contagem_total else None
        for _ in range(reamostragens):
            soma_r, contagem_r = 0, 0
            for _ in range(n_grupos):
                soma_grupo, contagem_grupo = somas[chaves[gerador.randrange(n_grupos)]]
                soma_r += soma_grupo
                contagem_r += contagem_grupo
            if contagem_r:
                replicas.append(soma_r / contagem_r)
    else:
        observado = estatistica_fn([v for chave in chaves for v in grupos[chave]])
        for _ in range(reamostragens):
            chaves_reamostradas = [chaves[gerador.randrange(n_grupos)] for _ in range(n_grupos)]
            valores_achatados = [v for chave in chaves_reamostradas for v in grupos[chave]]
            if valores_achatados:
                replicas.append(estatistica_fn(valores_achatados))

    replicas.sort()
    alfa = 1 - confianca
    total = len(replicas)
    if total == 0:
        return {"observado": observado, "ic_lo": None, "ic_hi": None, "n_grupos": n_grupos}
    indice_lo = max(0, int(total * (alfa / 2)))
    indice_hi = min(total - 1, int(total * (1 - alfa / 2)))
    return {"observado": observado, "ic_lo": replicas[indice_lo], "ic_hi": replicas[indice_hi],
           "n_grupos": n_grupos}


def diferenca_pareada_bootstrap(pares: list[tuple[float, float]], *, semente: int = 0,
                                reamostragens: int = 10000, confianca: float = 0.95) -> dict:
    """IC por bootstrap da diferença média pareada (b - a), dentro da
    mesma unidade (ex.: mesma captura-base, 0% vs 20% de perda)."""
    diferencas = [b - a for a, b in pares]
    if not diferencas:
        return {"diferenca_media": None, "ic_lo": None, "ic_hi": None, "n": 0}
    media_observada = statistics.fmean(diferencas)
    ic_lo, ic_hi = _bootstrap_ic(diferencas, statistics.fmean, semente=semente, reamostragens=reamostragens)
    return {"diferenca_media": media_observada, "ic_lo": ic_lo, "ic_hi": ic_hi, "n": len(diferencas)}


def holm(p_valores: list[float]) -> list[dict]:
    """Correção de Holm-Bonferroni para comparações múltiplas. Devolve,
    na ordem ORIGINAL de entrada, um dict por hipótese com o p-valor
    ajustado e se é significativa a alfa=0.05."""
    indexados = sorted(range(len(p_valores)), key=lambda i: p_valores[i])
    m = len(p_valores)
    ajustados = [None] * m
    maior_ate_agora = 0.0
    for posicao, indice_original in enumerate(indexados):
        fator = m - posicao
        ajustado = min(1.0, p_valores[indice_original] * fator)
        maior_ate_agora = max(maior_ate_agora, ajustado)  # mantém monotonicidade (step-down)
        ajustados[indice_original] = maior_ate_agora
    return [{"indice": i, "p_original": p_valores[i], "p_ajustado": ajustados[i],
            "significativo_0_05": ajustados[i] < 0.05} for i in range(m)]


def mcc(vp: int, fp: int, fn: int, vn: int) -> float | str:
    """Coeficiente de correlação de Matthews. Devolve ``"indefinido"``
    (texto, nunca 0 nem 1) quando o denominador é zero."""
    denominador = math.sqrt((vp + fp) * (vp + fn) * (vn + fp) * (vn + fn))
    if denominador == 0:
        return "indefinido"
    return (vp * vn - fp * fn) / denominador


def precisao_revocacao_f1(vp: int, fp: int, fn: int, vn: int) -> dict:
    precisao = vp / (vp + fp) if (vp + fp) > 0 else "indefinido"
    revocacao = vp / (vp + fn) if (vp + fn) > 0 else "indefinido"
    if isinstance(precisao, str) or isinstance(revocacao, str) or (precisao + revocacao) == 0:
        f1 = "indefinido"
    else:
        f1 = 2 * precisao * revocacao / (precisao + revocacao)
    taxa_fp = fp / (fp + vn) if (fp + vn) > 0 else "indefinido"
    return {"precisao": precisao, "revocacao": revocacao, "f1": f1, "taxa_fp": taxa_fp,
           "mcc": mcc(vp, fp, fn, vn)}


# -- segundo cálculo independente (CLAUDE.md 7.1: "confira as métricas
# principais com um segundo cálculo independente, escrito sem reaproveitar
# o primeiro") --------------------------------------------------------------

def mediana_por_ordenacao_manual(valores: list[float]) -> float | None:
    """Reimplementação deliberadamente diferente de ``statistics.median``
    (ordenação manual + indexação direta, sem usar a função da lib
    padrão), só para conferir o resultado do cálculo principal."""
    if not valores:
        return None
    ordenados = sorted(valores)
    n = len(ordenados)
    meio = n // 2
    if n % 2 == 1:
        return ordenados[meio]
    return (ordenados[meio - 1] + ordenados[meio]) / 2


def proporcao_por_contagem_manual(sucessos: int, total: int) -> float | None:
    """Reimplementação trivial e independente de ``p = sucessos/total``,
    usada só para o segundo cálculo (divisão feita "na mão", sem
    reaproveitar nenhuma função auxiliar do resto do módulo)."""
    if total == 0:
        return None
    contador = 0
    for _ in range(sucessos):
        contador += 1
    return contador / total
