"""Transformações sem parâmetros ajustados."""

from __future__ import annotations

from math import expm1, log1p

from preprocessing.base import Transformer, register
from preprocessing.errors import PreprocessingError


_ROUNDING = 1e-9


@register
class Log1p(Transformer):
    """``ln(1 + x)`` para contagens, volumes e durações (``x >= 0``).

    A função existe para ``x > -1``, mas as métricas a que se destina não são
    negativas; um valor negativo indica erro de origem e é recusado.
    """

    name = "log1p"
    summary = "logaritmo natural de 1 + x; comprime caudas longas"
    formula = "x' = ln(1 + x); x = expm1(x')"
    stateful = False
    fit_memory = "nenhuma"

    def _apply(self, value: float) -> tuple[float, tuple[str, ...]]:
        if value < 0:
            raise PreprocessingError("log1p: domínio é x >= 0")
        return log1p(value), ()

    def _inverse(self, value: float) -> float:
        if value < 0:
            if value < -_ROUNDING:
                raise PreprocessingError("log1p: a inversa só aceita valores >= 0")
            return 0.0  # resíduo de arredondamento da inversa de um scaler
        try:
            return expm1(value)
        except OverflowError:
            raise PreprocessingError("log1p: a inversa excede o alcance de float") from None
