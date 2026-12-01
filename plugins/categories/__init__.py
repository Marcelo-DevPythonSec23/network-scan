"""Categorias de plugin do Network Scanner.

Cada categoria define um tipo de verificação com seus próprios requisitos,
permissões e limites operacionais.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal


PluginCategory = Literal[
    "discovery", "audit", "vuln", "auth_audit", "protocol", "forensics", "intrusive"
]


@dataclass(frozen=True)
class PluginCategoryDef:
    """Definição de uma categoria de plugin."""

    name: PluginCategory
    title: str
    description: str
    requires_authorization: bool = False
    requires_confirmation: bool = False
    max_concurrent: int = 10
    default_timeout: float = 10.0
    max_timeout: float = 300.0


CATEGORIES: dict[PluginCategory, PluginCategoryDef] = {
    "discovery": PluginCategoryDef(
        name="discovery",
        title="Descoberta",
        description="Identificação e descoberta de ativos, serviços e características de rede.",
        requires_authorization=False,
        requires_confirmation=False,
        max_concurrent=128,
        default_timeout=1.0,
        max_timeout=300.0,
    ),
    "audit": PluginCategoryDef(
        name="audit",
        title="Auditoria",
        description="Auditoria de configurações e identificação de comportamentos inseguros.",
        requires_authorization=False,
        requires_confirmation=False,
        max_concurrent=32,
        default_timeout=5.0,
        max_timeout=60.0,
    ),
    "vuln": PluginCategoryDef(
        name="vuln",
        title="Vulnerabilidades",
        description="Verificações de vulnerabilidades conhecidas e condições de exposição.",
        requires_authorization=True,
        requires_confirmation=False,
        max_concurrent=16,
        default_timeout=10.0,
        max_timeout=60.0,
    ),
    "auth_audit": PluginCategoryDef(
        name="auth_audit",
        title="Auditoria de autenticação",
        description="Auditoria autorizada de mecanismos de autenticação e configuração de acesso.",
        requires_authorization=True,
        requires_confirmation=True,
        max_concurrent=4,
        default_timeout=15.0,
        max_timeout=120.0,
    ),
    "protocol": PluginCategoryDef(
        name="protocol",
        title="Protocolo",
        description="Análise de protocolos, implementações e comportamentos.",
        requires_authorization=False,
        requires_confirmation=False,
        max_concurrent=32,
        default_timeout=5.0,
        max_timeout=60.0,
    ),
    "forensics": PluginCategoryDef(
        name="forensics",
        title="Forense",
        description="Coleta e análise de evidências técnicas, metadados e artefatos de rede.",
        requires_authorization=False,
        requires_confirmation=False,
        max_concurrent=16,
        default_timeout=10.0,
        max_timeout=60.0,
    ),
    "intrusive": PluginCategoryDef(
        name="intrusive",
        title="Intrusivo",
        description="Testes ativos que podem alterar o estado do alvo, provocar impacto ou exigir maior controle operacional.",
        requires_authorization=True,
        requires_confirmation=True,
        max_concurrent=2,
        default_timeout=30.0,
        max_timeout=300.0,
    ),
}


def get_category(name: PluginCategory) -> PluginCategoryDef:
    """Retorna a definição de uma categoria, ou None se não existir."""
    return CATEGORIES.get(name)


def list_categories() -> list[PluginCategoryDef]:
    """Retorna todas as categorias definidas."""
    return list(CATEGORIES.values())
