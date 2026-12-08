"""Sistema de scripts e plugins do Network Scanner.

Inspirado conceitualmente no NSE do Nmap, permite que funcionalidades
especializadas sejam desenvolvidas separadamente e executadas pelo motor
principal, com controle de permissões, timeouts e isolamento de falhas.
"""

from plugins.manifest import PluginManifest, PluginParameter
from plugins.registry import registry
from plugins.engine import PluginEngine, PluginExecutionError, PluginPermissionError

__all__ = [
    "PluginManifest",
    "PluginParameter",
    "registry",
    "PluginEngine",
    "PluginExecutionError",
    "PluginPermissionError",
]
