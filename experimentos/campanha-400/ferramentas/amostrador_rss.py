"""Amostra RSS de um processo alvo, de fora dele, via /proc/PID/statm.

``max_rss_kib`` do próprio NEXUS é o pico desde o início do processo
(``resource.getrusage``) e nunca diminui — não serve para curva nem para
detectar vazamento (ver PROTOCOLO.md, seção 3.1). Por isso a amostragem
externa é obrigatória para M.
"""

from __future__ import annotations

import os
import threading
import time

PAGE_SIZE = os.sysconf("SC_PAGE_SIZE") if hasattr(os, "sysconf") else 4096


def rss_bytes(pid: int) -> int | None:
    try:
        with open(f"/proc/{pid}/statm", encoding="ascii") as arquivo:
            campos = arquivo.read().split()
        return int(campos[1]) * PAGE_SIZE  # campo 2 = RSS, em páginas
    except (OSError, IndexError, ValueError):
        return None


class AmostradorRSS:
    """Roda em thread própria; ``parar()`` devolve a série e o pico."""

    def __init__(self, pid: int, intervalo_s: float = 0.5) -> None:
        self._pid = pid
        self._intervalo = intervalo_s
        self._serie: list[tuple[float, int]] = []
        self._parar = threading.Event()
        self._thread = threading.Thread(target=self._rodar, daemon=True)

    def _rodar(self) -> None:
        inicio = time.monotonic()
        while not self._parar.is_set():
            valor = rss_bytes(self._pid)
            if valor is not None:
                self._serie.append((time.monotonic() - inicio, valor))
            self._parar.wait(self._intervalo)

    def iniciar(self) -> None:
        self._thread.start()

    def parar(self) -> dict:
        self._parar.set()
        self._thread.join(timeout=5)
        valores = [valor for _, valor in self._serie]
        return {
            "serie_s_bytes": self._serie,
            "rss_inicial_bytes": valores[0] if valores else None,
            "rss_pico_bytes": max(valores) if valores else None,
            "rss_final_bytes": valores[-1] if valores else None,
            "n_amostras": len(valores),
        }


def inclinacao_terco_final(serie: list[tuple[float, int]]) -> float | None:
    """Mínimos quadrados simples sobre o terço final da série (bytes/s)."""
    if len(serie) < 6:
        return None
    corte = len(serie) - len(serie) // 3
    pontos = serie[corte:]
    if len(pontos) < 3:
        return None
    media_x = sum(x for x, _ in pontos) / len(pontos)
    media_y = sum(y for _, y in pontos) / len(pontos)
    variancia_x = sum((x - media_x) ** 2 for x, _ in pontos)
    if variancia_x == 0:
        return None
    covariancia = sum((x - media_x) * (y - media_y) for x, y in pontos)
    return covariancia / variancia_x
