"""Módulo de avaliação de segurança: verificações baseadas em evidências."""

from assessment.finding import Finding, FindingSeverity, FindingConfidence
from assessment.security import assess_security

__all__ = [
    "Finding",
    "FindingSeverity",
    "FindingConfidence",
    "assess_security",
]
