"""Comparações entre execuções: baseline x candidato, tamanhos de carga, configurações.

A unidade de repetição é a execução (run), nunca o pacote ou o registro
individual dentro de uma execução — comparar pacotes como se fossem réplicas
independentes infla artificialmente o tamanho amostral.
"""

from __future__ import annotations

from dataclasses import dataclass

from experiments.analysis.statistics import effect_size_cliffs_delta, median, summarize


@dataclass
class Comparison:
    label_a: str
    label_b: str
    metric: str
    n_a: int
    n_b: int
    median_a: float | None
    median_b: float | None
    median_diff: float | None
    cliffs_delta: float | None
    note: str | None = None


def compare(label_a: str, values_a: list[float], label_b: str, values_b: list[float],
           metric: str) -> Comparison:
    """Compara duas séries de valores da mesma métrica (mesma semântica de medição).

    Não calcula significância estatística formal (exigiria uma escolha de
    teste e suas premissas, fora do escopo deste módulo); reporta diferença de
    mediana e tamanho de efeito não-paramétrico (delta de Cliff), explícitos
    sobre o que são e o que não são.
    """
    note = None
    if len(values_a) < 2 or len(values_b) < 2:
        note = "menos de 2 execuções em um dos lados; comparação é só descritiva"
    med_a = median(values_a) if values_a else None
    med_b = median(values_b) if values_b else None
    diff = None if med_a is None or med_b is None else med_b - med_a
    return Comparison(
        label_a=label_a, label_b=label_b, metric=metric, n_a=len(values_a), n_b=len(values_b),
        median_a=med_a, median_b=med_b, median_diff=diff,
        cliffs_delta=effect_size_cliffs_delta(values_a, values_b), note=note)


def compare_by_independent_variable(groups: dict[str, list[float]], metric: str) -> list[Comparison]:
    """Compara cada nível de uma variável independente contra o menor nível (baseline).

    Útil para "throughput por tamanho de carga" ou "latência por nº de fluxos":
    ``groups`` é ``{rótulo_do_nível: [valores_das_runs]}``, ordenado pelo
    chamador do menor para o maior nível.
    """
    labels = list(groups)
    if not labels:
        return []
    baseline_label = labels[0]
    baseline = groups[baseline_label]
    return [compare(baseline_label, baseline, label, groups[label], metric)
            for label in labels[1:]]


def summarize_groups(groups: dict[str, list[float]], *, seed: int) -> dict[str, dict]:
    return {label: summarize(values, seed=seed) for label, values in groups.items()}
