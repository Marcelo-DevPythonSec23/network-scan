"""Estatística descritiva sobre listas de medidas de um run. Só biblioteca padrão.

O posto usado nos percentis é o "nearest rank" (mesmo critério de
``experiments/worker.py::percentiles``), para que número calculado aqui bata
com o que já está em ``latency.summary`` nos dados brutos.
"""

from __future__ import annotations

import math
import random


def percentile(values: list[float], share: int) -> float:
    """``share`` em 0–100; posto mais próximo, 1-indexado."""
    ordered = sorted(values)
    size = len(ordered)
    if size == 0:
        raise ValueError("lista vazia")
    rank = (size * share + 99) // 100 - 1
    return ordered[max(0, min(size - 1, rank))]


def mean(values: list[float]) -> float:
    return math.fsum(values) / len(values)


def median(values: list[float]) -> float:
    ordered = sorted(values)
    size = len(ordered)
    mid = size // 2
    if size % 2:
        return ordered[mid]
    return (ordered[mid - 1] + ordered[mid]) / 2


def variance(values: list[float]) -> float | None:
    """Amostral (ddof=1); ``None`` com menos de 2 pontos."""
    if len(values) < 2:
        return None
    m = mean(values)
    return math.fsum((x - m) ** 2 for x in values) / (len(values) - 1)


def stdev(values: list[float]) -> float | None:
    v = variance(values)
    return None if v is None else math.sqrt(v)


def iqr(values: list[float]) -> float:
    return percentile(values, 75) - percentile(values, 25)


def coefficient_of_variation(values: list[float]) -> float | None:
    m = mean(values)
    s = stdev(values)
    if s is None or m == 0:
        return None
    return s / m


def bootstrap_ci_median(values: list[float], *, seed: int, resamples: int = 2000,
                        alpha: float = 0.05) -> tuple[float, float] | None:
    """IC de ``1 - alpha`` para a mediana, via bootstrap não-paramétrico sobre as runs.

    Precisa de ao menos 3 execuções para ter sentido; menos que isso, ``None``
    (documentar como IC indisponível, não inventar um valor).
    """
    if len(values) < 3:
        return None
    rng = random.Random(seed)
    size = len(values)
    medians = sorted(median([values[rng.randrange(size)] for _ in range(size)])
                     for _ in range(resamples))
    low = percentile(medians, int(round(alpha / 2 * 100)))
    high = percentile(medians, int(round((1 - alpha / 2) * 100)))
    return low, high


def summarize(values: list[float], *, seed: int) -> dict:
    """Um dicionário pronto para uma linha de ``test_summary.csv`` (sem os IDs)."""
    if not values:
        return {"mean": None, "median": None, "min": None, "max": None, "stdev": None,
                "variance": None, "p50": None, "p90": None, "p95": None, "p99": None,
                "iqr": None, "cv": None, "ci95_low": None, "ci95_high": None}
    ci = bootstrap_ci_median(values, seed=seed)
    return {
        "mean": mean(values), "median": median(values), "min": min(values), "max": max(values),
        "stdev": stdev(values), "variance": variance(values),
        "p50": percentile(values, 50), "p90": percentile(values, 90),
        "p95": percentile(values, 95), "p99": percentile(values, 99),
        "iqr": iqr(values), "cv": coefficient_of_variation(values),
        "ci95_low": None if ci is None else ci[0], "ci95_high": None if ci is None else ci[1],
    }


def effect_size_cliffs_delta(baseline: list[float], candidate: list[float]) -> float | None:
    """Delta de Cliff: fração de pares onde candidate > baseline menos o inverso.

    Não-paramétrico, não assume distribuições; -1..1, 0 = sem diferença.
    ``None`` se alguma lista estiver vazia.
    """
    if not baseline or not candidate:
        return None
    greater = sum(1 for a in candidate for b in baseline if a > b)
    less = sum(1 for a in candidate for b in baseline if a < b)
    return (greater - less) / (len(baseline) * len(candidate))
