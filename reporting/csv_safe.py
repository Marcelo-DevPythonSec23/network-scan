"""CSV seguro para planilhas.

Nomes de host, caminhos HTTP e cabeçalhos vêm da rede: uma célula iniciada por
``=``, ``+``, ``-`` ou ``@`` seria executada como fórmula ao abrir o arquivo.
"""

from __future__ import annotations

import csv
import io
from typing import Iterable

_FORMULA = ("=", "+", "-", "@", "\t", "\r", "\n")


def csv_cell(value: object) -> object:
    """Neutraliza fórmulas em textos; números passam intactos."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return str(value).lower()
    if isinstance(value, (int, float)):
        return value
    text = str(value)
    return "'" + text if text.lstrip(" ").startswith(_FORMULA) else text


def csv_text(header: Iterable[str], rows: Iterable[Iterable[object]]) -> str:
    """Tabela completa, sem quebra de linha final."""
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(list(header))
    for row in rows:
        writer.writerow([csv_cell(value) for value in row])
    return buffer.getvalue().rstrip("\n")
