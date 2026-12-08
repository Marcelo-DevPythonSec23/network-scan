"""Módulo de avaliação de vulnerabilidades.

Fornece verificações passivas de vulnerabilidade baseadas em evidências
observadas (scan, serviços, HTTP, fingerprint de SO).
"""

from vuln.vulnerability import Vulnerability, VulnSeverity, VulnConfidence
from vuln.checks import assess_vulnerabilities

__all__ = [
    "Vulnerability",
    "VulnSeverity",
    "VulnConfidence",
    "assess_vulnerabilities",
]
