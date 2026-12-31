"""StandardScaler, RobustScaler e MinMaxScaler.

Quando o divisor seria zero (dados constantes) usa-se 1: a saída do conjunto de
ajuste fica em zero (ou no limite inferior), valores novos continuam
distinguíveis e a inversa permanece exata. O parâmetro ``constant`` registra o
caso.
"""

from __future__ import annotations

from typing import Any

from preprocessing.base import (
    CLIPPED, OUT_OF_RANGE, Transformer, expect_keys, positive_int, register,
)
from preprocessing.errors import NotFittedError, PreprocessingError
from preprocessing.statistics import DEFAULT_MAX_SAMPLES, Samples, Welford
from preprocessing.validation import finite, number


def _numbers(params: object, keys: tuple[str, ...], where: str,
             extra: tuple[str, ...] = ()) -> dict[str, Any]:
    values = expect_keys(params, (*keys, *extra), where)
    return {**values, **{key: number(values[key], f"{where}.{key}") for key in keys}}


def _flag(value: object, what: str) -> bool:
    if not isinstance(value, bool):
        raise PreprocessingError(f"{what}: esperado true ou false")
    return value


@register
class StandardScaler(Transformer):
    """``z = (x - média) / desvio``, acumulados por Welford.

    O padrão é o desvio populacional (``ddof=0``), pois o conjunto de ajuste é a
    própria população de referência; ``ddof=1`` usa o amostral.
    """

    name = "standard"
    summary = "padronização por média e desvio padrão"
    formula = "z = (x - mean) / std"

    def __init__(self, ddof: int = 0) -> None:
        if isinstance(ddof, bool) or ddof not in (0, 1):
            raise PreprocessingError("standard.ddof: use 0 (populacional) ou 1 (amostral)")
        super().__init__()
        self.ddof = ddof
        self._stats = Welford()
        self.mean = 0.0
        self.scale = 1.0
        self.constant = False

    def _add(self, value: float) -> None:
        self._stats.add(value)

    def _finalize(self) -> None:
        stats = self._stats
        deviation = stats.std(self.ddof)
        self.constant = stats.minimum == stats.maximum
        if not deviation and not self.constant:
            raise PreprocessingError("standard: variância abaixo da precisão de float")
        self.mean = stats.mean
        self.scale = deviation or 1.0

    def _apply(self, value: float) -> tuple[float, tuple[str, ...]]:
        return (value - self.mean) / self.scale, ()

    def _inverse(self, value: float) -> float:
        return value * self.scale + self.mean

    def options(self) -> dict[str, Any]:
        return {"ddof": self.ddof}

    def params(self) -> dict[str, Any]:
        self._require()
        stats = self._stats
        return {"count": stats.count, "mean": self.mean, "m2": stats.m2,
                "min": stats.minimum, "max": stats.maximum, "scale": self.scale,
                "constant": self.constant}

    def load(self, params: dict[str, Any]) -> None:
        values = _numbers(params, ("mean", "m2", "min", "max", "scale"), self.name,
                          ("count", "constant"))
        count = positive_int(values["count"], "standard.count")
        if (values["scale"] <= 0 or values["m2"] < 0 or values["min"] > values["max"]
                or count <= self.ddof):
            raise PreprocessingError("standard: parâmetros incoerentes")
        # O estado completo permite continuar o ajuste com partial_fit.
        stats = Welford()
        stats.count, stats.mean, stats.m2 = count, values["mean"], values["m2"]
        stats.minimum, stats.maximum = values["min"], values["max"]
        self._stats = stats
        self.mean, self.scale = values["mean"], values["scale"]
        self.constant = _flag(values["constant"], "standard.constant")
        self._ready = True


@register
class RobustScaler(Transformer):
    """``x' = (x - mediana) / IQR``, com quantis exatos (tipo 7).

    Precisa de todo o conjunto de referência em memória durante o ajuste; só a
    mediana e os quartis são persistidos, por isso um ajuste recarregado não
    pode ser continuado.
    """

    name = "robust"
    summary = "centraliza pela mediana e escala pelo intervalo interquartil"
    formula = "x' = (x - median) / (q3 - q1)"
    fit_memory = "proporcional ao conjunto de referência (8 bytes por valor)"

    def __init__(self, max_samples: int = DEFAULT_MAX_SAMPLES) -> None:
        super().__init__()
        self.max_samples = max_samples
        self._samples: Samples | None = Samples(max_samples)
        self.median = self.q1 = self.q3 = 0.0
        self.scale = 1.0
        self.constant = False
        self.count = 0

    def _add(self, value: float) -> None:
        if self._samples is None:
            raise PreprocessingError(
                "robust: parâmetros carregados não guardam as amostras; ajuste de novo")
        self._samples.add(value)

    def _finalize(self) -> None:
        if self._samples is None or not len(self._samples):
            raise NotFittedError("robust: nenhum valor para ajustar")
        q1, median, q3 = self._samples.quantiles(0.25, 0.5, 0.75)
        spread = finite(q3 - q1, "iqr")
        self.q1, self.median, self.q3 = q1, median, q3
        self.constant = not spread
        self.scale = spread or 1.0
        self.count = len(self._samples)

    def _apply(self, value: float) -> tuple[float, tuple[str, ...]]:
        return (value - self.median) / self.scale, ()

    def _inverse(self, value: float) -> float:
        return value * self.scale + self.median

    def options(self) -> dict[str, Any]:
        return {"max_samples": self.max_samples}

    def params(self) -> dict[str, Any]:
        self._require()
        return {"count": self.count, "median": self.median, "q1": self.q1, "q3": self.q3,
                "scale": self.scale, "constant": self.constant,
                "quantile_method": "linear-type7"}

    def load(self, params: dict[str, Any]) -> None:
        values = _numbers(params, ("median", "q1", "q3", "scale"), self.name,
                          ("count", "constant", "quantile_method"))
        if values["quantile_method"] != "linear-type7":
            raise PreprocessingError("robust: método de quantil não suportado")
        if values["scale"] <= 0 or not values["q1"] <= values["median"] <= values["q3"]:
            raise PreprocessingError("robust: parâmetros incoerentes")
        self.count = positive_int(values["count"], "robust.count")
        self.median, self.q1, self.q3 = values["median"], values["q1"], values["q3"]
        self.scale = values["scale"]
        self.constant = _flag(values["constant"], "robust.constant")
        self._samples = None
        self._ready = True


@register
class MinMaxScaler(Transformer):
    """``x' = low + (x - min) / (max - min) * (high - low)``.

    Valores fora de ``[min, max]`` são marcados e, por padrão (``keep``),
    extrapolados sem perda. ``clip`` limita ao intervalo de destino (o original
    continua no resultado do pipeline) e ``error`` recusa o valor.
    """

    name = "minmax"
    summary = "leva o intervalo observado para um intervalo de destino"
    formula = "x' = low + (x - min) / (max - min) * (high - low)"
    POLICIES = ("keep", "clip", "error")

    def __init__(self, feature_range: "list[float] | tuple[float, float]" = (0.0, 1.0),
                 out_of_range: str = "keep") -> None:
        if not isinstance(feature_range, (list, tuple)) or len(feature_range) != 2:
            raise PreprocessingError("minmax.feature_range: use [mínimo, máximo]")
        low, high = (number(item, "minmax.feature_range") for item in feature_range)
        if not low < high:
            raise PreprocessingError("minmax.feature_range: mínimo deve ser menor que o máximo")
        finite(high - low, "minmax.feature_range")
        if out_of_range not in self.POLICIES:
            raise PreprocessingError(f"minmax.out_of_range: use um de {', '.join(self.POLICIES)}")
        super().__init__()
        self.low, self.high = low, high
        self.out_of_range = out_of_range
        self.data_min = self.data_max = 0.0
        self.count = 0
        self.constant = False

    def _add(self, value: float) -> None:
        if not self.count:
            self.data_min = self.data_max = value
        else:
            self.data_min = min(self.data_min, value)
            self.data_max = max(self.data_max, value)
        self.count += 1

    def _finalize(self) -> None:
        if not self.count:
            raise NotFittedError("minmax: nenhum valor para ajustar")
        finite(self.data_max - self.data_min, "minmax: max - min")
        self.constant = self.data_min == self.data_max

    @property
    def _span(self) -> float:
        return (self.data_max - self.data_min) or 1.0

    def _apply(self, value: float) -> tuple[float, tuple[str, ...]]:
        outside = not self.data_min <= value <= self.data_max
        if outside and self.out_of_range == "error":
            raise PreprocessingError("minmax: valor fora do intervalo do ajuste")
        result = self.low + (value - self.data_min) / self._span * (self.high - self.low)
        if not outside:
            return result, ()
        if self.out_of_range == "clip":
            clipped = min(max(result, self.low), self.high)
            return clipped, (OUT_OF_RANGE, CLIPPED) if clipped != result else (OUT_OF_RANGE,)
        return result, (OUT_OF_RANGE,)

    def _inverse(self, value: float) -> float:
        return self.data_min + (value - self.low) / (self.high - self.low) * self._span

    def options(self) -> dict[str, Any]:
        return {"feature_range": [self.low, self.high], "out_of_range": self.out_of_range}

    def params(self) -> dict[str, Any]:
        self._require()
        return {"count": self.count, "min": self.data_min, "max": self.data_max,
                "constant": self.constant}

    def load(self, params: dict[str, Any]) -> None:
        values = _numbers(params, ("min", "max"), self.name, ("count", "constant"))
        if values["min"] > values["max"]:
            raise PreprocessingError("minmax: parâmetros incoerentes")
        finite(values["max"] - values["min"], "minmax: max - min")
        self.count = positive_int(values["count"], "minmax.count")
        self.data_min, self.data_max = values["min"], values["max"]
        self.constant = _flag(values["constant"], "minmax.constant")
        self._ready = True
