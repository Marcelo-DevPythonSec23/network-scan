"""O que um executor entrega ao worker: só ``run`` fica dentro do cronômetro."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable


@dataclass
class Plan:
    run: Callable[[], Any]
    observe: Callable[[Any], dict] = lambda raw: {}
    digest: Callable[[Any], str] | None = None
    events: tuple[list, Callable[[Any], Any]] | None = None  # latência por evento
    units: dict = field(default_factory=dict)  # packets, records, bytes
    catches: tuple[type[BaseException], ...] = ()  # falha prevista e tratada pelo caso
    repeatable: bool = True
    cpu_children: bool = False
