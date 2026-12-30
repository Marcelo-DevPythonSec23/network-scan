"""Módulo de relatórios técnicos e inventário de ativos.

Consolida resultados de múltiplas execuções do scanner em relatórios
técnicos com estatísticas, inventário de ativos, achados e vulnerabilidades.
"""

from reporting.models import AssetRecord, ExecutionRecord, ObservationHistory
from reporting.inventory import AssetInventory, generate_inventory_report
from reporting.report import TechnicalReport, generate_report

__all__ = [
    "AssetRecord",
    "ExecutionRecord",
    "ObservationHistory",
    "AssetInventory",
    "TechnicalReport",
    "generate_inventory_report",
    "generate_report",
]
