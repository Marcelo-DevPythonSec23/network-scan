"""Definição dos 400 casos, um módulo por grupo.

Os IDs seguem a ordem de definição. ``manifests/catalog.lock.json`` fixa o
conteúdo de cada ID: reordenar ou mudar um caso exige atualizar o lock de
propósito.
"""

from __future__ import annotations

from typing import Any

SEED = 20261231


class Group:
    def __init__(self, prefix: str, timeout: int) -> None:
        self.prefix, self.timeout = prefix, timeout
        self.cases: list[dict[str, Any]] = []

    def add(self, description: str, *, operation: str, fixture: str, params: dict,
            objective: str, expected: str, accept: list, measure: str,
            independent: dict | None = None, controlled: dict | None = None,
            requires: str = "", hypothesis: str | None = None,
            timeout: int | None = None) -> None:
        number = len(self.cases) + 1
        self.cases.append({
            "id": f"{self.prefix}-{number:03d}", "category": self.prefix,
            "description": description, "objective": objective, "hypothesis": hypothesis,
            "operation": operation, "input": {"fixture": fixture, "params": params},
            "controlled": controlled or {"seed": SEED, "process": "novo por repetição"},
            "independent": independent or {},
            "expected": expected, "acceptance": [list(item) for item in accept],
            "measurements": measure.split(), "timeout_seconds": timeout or self.timeout,
            "requires": requires.split(),
            "failure_classes": ["assertion_failed", "crash", "timeout", "resource_limit",
                                "missing_capability", "harness_error"],
            "reproducibility": {"seed": SEED, "fixture_hash": "sha256 registrado na execução"},
        })


OK = ("run.completed", "==", True)
PERF = "time.wall_seconds time.cpu_seconds memory.rss_peak_bytes"


def same(metric: str, truth: str) -> tuple:
    return (metric, "==", f"fixture.{truth}")
