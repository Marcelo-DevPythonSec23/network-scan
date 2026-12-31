"""Validação dos números que entram e saem das transformações."""

from __future__ import annotations

from math import isfinite

from preprocessing.errors import PreprocessingError


def number(value: object, what: str = "valor") -> float:
    """Converte para ``float`` finito ou falha.

    Textos e booleanos são recusados. Inteiros que não cabem exatamente em um
    ``float`` (acima de 2**53) também, para não haver arredondamento silencioso.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise PreprocessingError(f"{what}: esperado um número, recebido {type(value).__name__}")
    try:
        result = float(value)
    except OverflowError:
        raise PreprocessingError(f"{what}: inteiro grande demais para float") from None
    if not isfinite(result):
        raise PreprocessingError(f"{what}: NaN e infinito não são aceitos")
    if isinstance(value, int) and int(result) != value:
        raise PreprocessingError(f"{what}: inteiro perderia precisão ao virar float")
    return result


def finite(result: float, what: str) -> float:
    """Recusa resultados que estouraram durante a conta."""
    if not isfinite(result):
        raise PreprocessingError(f"{what}: o resultado excede o alcance de float")
    return result
