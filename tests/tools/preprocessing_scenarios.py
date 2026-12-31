"""Cenários de tráfego determinísticos para o pré-processamento.

Cada cenário é uma captura sintética; as métricas saem do motor de análise real.
"""

import random

from tests.tools.packets import Conversation, renumber

SEED = 1701


def _talk(number, *, request=100, responses=1, size=200, step=0.01, start=None, lose=0):
    """Uma conexão completa; ``lose`` segmentos do servidor são retransmitidos."""
    chat = Conversation(10000 + number, 80, start=1000.0 + number if start is None else start,
                        step=step).open()
    chat.client(b"q" * request)
    for index in range(responses):
        sequence = chat.seq["s"]
        chat.server(b"r" * size)
        if index < lose:
            chat.server(b"r" * size, seq=sequence)
    return chat.close().packets


def _connections(shapes):
    return renumber(*(_talk(number, **shape) for number, shape in enumerate(shapes)))


def _generator():
    return random.Random(SEED)


def low_volume():
    rng = _generator()
    return _connections([{"request": rng.randint(20, 60), "size": rng.randint(20, 90)}
                         for _ in range(12)])


def high_volume():
    rng = _generator()
    return _connections([{"responses": rng.randint(20, 40), "size": 1400} for _ in range(12)])


def bursts():
    return _connections([{"responses": 30, "size": 1200, "step": 0.0001, "start": 1000.0 + 5 * n}
                         for n in range(6)])


def long_connections():
    rng = _generator()
    return _connections([{"responses": 5, "step": rng.uniform(5, 30)} for _ in range(10)])


def short_connections():
    return _connections([{"responses": 1, "step": 0.001} for _ in range(20)])


def asymmetric():
    rng = _generator()
    return _connections([{"request": 20, "responses": int(rng.paretovariate(1.0)) + 1,
                          "size": 1000} for _ in range(25)])


def legitimate_outliers():
    shapes = [{"responses": 2} for _ in range(20)]
    shapes[7] = {"responses": 400, "size": 1400, "step": 0.001}  # cópia de segurança
    return _connections(shapes)


def constant_values():
    return _connections([{"responses": 3, "size": 500} for _ in range(10)])


def many_zeros():
    """Quase nenhuma retransmissão: o IQR dessa métrica é zero."""
    return _connections([{"responses": 3, "lose": 2 if number % 9 == 0 else 0}
                         for number in range(18)])


SCENARIOS = {function.__name__: function for function in (
    low_volume, high_volume, bursts, long_connections, short_connections, asymmetric,
    legitimate_outliers, constant_values, many_zeros,
)}
