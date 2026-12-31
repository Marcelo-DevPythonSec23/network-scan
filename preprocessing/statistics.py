"""Acumuladores estatísticos: Welford, extremos e quantis exatos."""

from __future__ import annotations

from array import array
from math import floor, sqrt

from preprocessing.errors import NotFittedError, PreprocessingError
from preprocessing.validation import finite

DEFAULT_MAX_SAMPLES = 1_000_000


class Welford:
    """Média e variância incrementais, em memória constante.

    Guarda também os extremos, para distinguir dados constantes de uma variância
    que sumiu por falta de precisão.
    """

    __slots__ = ("count", "mean", "m2", "minimum", "maximum")

    def __init__(self) -> None:
        self.count = 0
        self.mean = 0.0
        self.m2 = 0.0
        self.minimum = 0.0
        self.maximum = 0.0

    def add(self, value: float) -> None:
        count = self.count + 1
        delta = value - self.mean
        mean = self.mean + delta / count
        m2 = self.m2 + delta * (value - mean)
        # Verifica antes de gravar: um valor recusado não altera o estado.
        finite(mean, "média")
        finite(m2, "variância")
        if count == 1:
            self.minimum = self.maximum = value
        else:
            self.minimum = min(self.minimum, value)
            self.maximum = max(self.maximum, value)
        self.count, self.mean, self.m2 = count, mean, m2

    def variance(self, ddof: int = 0) -> float:
        """``ddof=0``: variância populacional; ``ddof=1``: amostral."""
        if self.count <= ddof:
            raise NotFittedError(f"variância exige mais de {ddof} valor(es)")
        return max(0.0, self.m2 / (self.count - ddof))

    def std(self, ddof: int = 0) -> float:
        return sqrt(self.variance(ddof))


def quantile(ordered: "array[float] | list[float]", fraction: float) -> float:
    """Quantil por interpolação linear (tipo 7 de Hyndman e Fan).

    A posição é ``(n - 1) * fraction``; é o padrão do NumPy e o método
    ``inclusive`` de ``statistics.quantiles``.
    """
    if not ordered:
        raise NotFittedError("quantil de um conjunto vazio")
    if not 0.0 <= fraction <= 1.0:
        raise PreprocessingError("quantil deve estar entre 0 e 1")
    position = (len(ordered) - 1) * fraction
    low = floor(position)
    weight = position - low
    if not weight:
        return ordered[low]
    below, above = ordered[low], ordered[low + 1]
    if below == above:
        return below
    return finite(below + (above - below) * weight, "quantil")


class Samples:
    """Conjunto de referência para quantis exatos.

    Quantis exatos exigem todos os valores (8 bytes cada). Ao passar de
    ``limit`` a operação falha: não há amostragem nem aproximação silenciosa.
    """

    __slots__ = ("limit", "_values", "_sorted")

    def __init__(self, limit: int = DEFAULT_MAX_SAMPLES) -> None:
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
            raise PreprocessingError("max_samples deve ser um inteiro positivo")
        self.limit = limit
        self._values: array[float] = array("d")
        self._sorted = True

    def __len__(self) -> int:
        return len(self._values)

    def add(self, value: float) -> None:
        if len(self._values) >= self.limit:
            raise PreprocessingError(
                f"quantis exatos limitados a {self.limit} valores (max_samples); "
                "aumente o limite ou use um conjunto de referência menor")
        self._values.append(value)
        self._sorted = False

    def quantiles(self, *fractions: float) -> list[float]:
        if not self._sorted:
            self._values = array("d", sorted(self._values))
            self._sorted = True
        return [quantile(self._values, fraction) for fraction in fractions]
