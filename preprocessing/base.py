"""Contrato comum das transformações e registro de algoritmos.

Um algoritmo novo é uma subclasse de ``Transformer`` passada a ``register``;
pipeline, serialização e CLI não precisam mudar.
"""

from __future__ import annotations

from typing import Any, ClassVar, Iterable, TypeVar

from preprocessing.errors import NotFittedError, PreprocessingError
from preprocessing.validation import finite, number

OUT_OF_RANGE = "out_of_range"
CLIPPED = "clipped"


class Transformer:
    """Transformação de uma variável numérica.

    Ciclo de vida: ``partial_fit`` para cada valor, ``finalize`` uma vez por
    lote e então ``transform``/``inverse``. Algoritmos sem estado já nascem
    prontos.
    """

    name: ClassVar[str]
    version: ClassVar[int] = 1
    summary: ClassVar[str] = ""
    formula: ClassVar[str] = ""
    stateful: ClassVar[bool] = True
    #: O que ``partial_fit`` precisa guardar para chegar ao resultado exato.
    fit_memory: ClassVar[str] = "constante"

    def __init__(self) -> None:
        self._ready = not self.stateful

    # -- ajuste -----------------------------------------------------------------

    def partial_fit(self, value: object) -> None:
        if self.stateful:
            self._add(number(value, self.name))
            self._ready = False

    def finalize(self) -> None:
        """Deriva os parâmetros do que foi acumulado."""
        if self.stateful and not self._ready:
            self._finalize()
            self._ready = True

    def fit(self, values: Iterable[object]) -> "Transformer":
        for value in values:
            self.partial_fit(value)
        self.finalize()
        return self

    @property
    def fitted(self) -> bool:
        return self._ready

    def _require(self) -> None:
        if not self._ready:
            raise NotFittedError(f"{self.name}: ajuste (fit) antes de transformar")

    # -- aplicação --------------------------------------------------------------

    def apply(self, value: object) -> tuple[float, tuple[str, ...]]:
        """Valor transformado e avisos sobre ele."""
        self._require()
        source = number(value, self.name)
        result, flags = self._apply(source)
        return finite(result, self.name), flags

    def transform(self, value: object) -> float:
        return self.apply(value)[0]

    def inverse(self, value: object) -> float:
        self._require()
        return finite(self._inverse(number(value, self.name)), f"{self.name} (inversa)")

    # -- persistência -----------------------------------------------------------

    def options(self) -> dict[str, Any]:
        """Escolhas do operador, repetíveis em um ajuste novo."""
        return {}

    def params(self) -> dict[str, Any]:
        """Parâmetros ajustados, suficientes para transformar de novo."""
        self._require()
        return {}

    def load(self, params: dict[str, Any]) -> None:
        """Restaura parâmetros validados; falha se forem incoerentes."""
        expect_keys(params, (), self.name)
        self._ready = True

    # -- ganchos ----------------------------------------------------------------

    def _add(self, value: float) -> None:
        raise NotImplementedError

    def _finalize(self) -> None:
        raise NotImplementedError

    def _apply(self, value: float) -> tuple[float, tuple[str, ...]]:
        raise NotImplementedError

    def _inverse(self, value: float) -> float:
        raise NotImplementedError


def expect_keys(values: object, keys: Iterable[str], where: str) -> dict[str, Any]:
    """Exige um objeto com exatamente estas chaves."""
    wanted = set(keys)
    if not isinstance(values, dict) or set(values) != wanted:
        raise PreprocessingError(
            f"{where}: esperado um objeto com as chaves {', '.join(sorted(wanted)) or '(nenhuma)'}")
    return values


def positive_int(value: object, what: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise PreprocessingError(f"{what}: esperado um inteiro positivo")
    return value


_REGISTRY: dict[str, type[Transformer]] = {}
_T = TypeVar("_T", bound=type[Transformer])


def register(cls: _T) -> _T:
    if cls.name in _REGISTRY and _REGISTRY[cls.name] is not cls:
        raise PreprocessingError(f"algoritmo já registrado: {cls.name}")
    _REGISTRY[cls.name] = cls
    return cls


def algorithms() -> dict[str, type[Transformer]]:
    return dict(sorted(_REGISTRY.items()))


def create(name: object, options: dict[str, Any] | None = None) -> Transformer:
    """Instancia pelo nome; só algoritmos registrados, nunca código do arquivo."""
    cls = _REGISTRY.get(name) if isinstance(name, str) else None
    if cls is None:
        raise PreprocessingError(
            f"algoritmo desconhecido {name!r} (disponíveis: {', '.join(sorted(_REGISTRY))})")
    try:
        return cls(**(options or {}))
    except TypeError:
        raise PreprocessingError(f"{name}: opção desconhecida") from None
