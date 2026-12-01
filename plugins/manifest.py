"""Metadados de plugin (manifesto).

Todo plugin declara um manifesto com identificador, nome, versão, categoria,
parâmetros, requisitos, permissões e limites operacionais. O motor valida
esses metadados antes de executar o módulo.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal


PluginCategory = Literal[
    "discovery", "audit", "vuln", "auth_audit", "protocol", "forensics", "intrusive"
]


@dataclass(frozen=True)
class PluginParameter:
    """Um parâmetro de entrada de plugin."""

    name: str
    type: Literal["string", "integer", "boolean", "choice"] = "string"
    required: bool = False
    default: object = None
    choices: tuple[str, ...] = ()
    description: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name.strip():
            raise ValueError("parameter name cannot be empty")
        if self.type not in {"string", "integer", "boolean", "choice"}:
            raise ValueError(f"unsupported parameter type: {self.type}")
        if self.type == "choice" and not self.choices:
            raise ValueError("choice parameters must define choices")


@dataclass(frozen=True)
class PluginManifest:
    """Manifesto de um plugin."""

    identifier: str
    name: str
    version: str
    author: str
    description: str
    category: PluginCategory
    compatibility: str
    parameters: tuple[PluginParameter, ...] = ()
    requirements: tuple[str, ...] = ()
    permissions: tuple[str, ...] = ()
    operational_limits: tuple[str, ...] = ()
    execution_type: Literal["passive", "active", "intrusive"] = "passive"
    result_format: Literal["text", "json", "csv"] = "text"

    CATEGORIES = (
        "discovery", "audit", "vuln", "auth_audit", "protocol",
        "forensics", "intrusive",
    )
    EXECUTION_TYPES = ("passive", "active", "intrusive")
    RESULT_FORMATS = ("text", "json", "csv")

    def __post_init__(self) -> None:
        if not isinstance(self.identifier, str) or not self.identifier.strip():
            raise ValueError("identifier cannot be empty")
        if not isinstance(self.name, str) or not self.name.strip():
            raise ValueError("name cannot be empty")
        if not isinstance(self.version, str) or not self.version.strip():
            raise ValueError("version cannot be empty")
        if not isinstance(self.author, str) or not self.author.strip():
            raise ValueError("author cannot be empty")
        if not isinstance(self.description, str) or not self.description.strip():
            raise ValueError("description cannot be empty")
        if self.category not in self.CATEGORIES:
            raise ValueError(f"unsupported category: {self.category}")
        if not isinstance(self.compatibility, str) or not self.compatibility.strip():
            raise ValueError("compatibility cannot be empty")
        if self.execution_type not in self.EXECUTION_TYPES:
            raise ValueError(f"unsupported execution type: {self.execution_type}")
        if self.result_format not in self.RESULT_FORMATS:
            raise ValueError(f"unsupported result format: {self.result_format}")
        object.__setattr__(self, "parameters", tuple(self.parameters))
        object.__setattr__(self, "requirements", tuple(self.requirements))
        object.__setattr__(self, "permissions", tuple(self.permissions))
        object.__setattr__(self, "operational_limits", tuple(self.operational_limits))
