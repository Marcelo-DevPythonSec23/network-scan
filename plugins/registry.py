"""Registro de plugins do Network Scanner.

Gerencia o registro, descoberta e carregamento controlado de plugins.
Plugins são módulos Python que expõem um manifesto e uma função de execução.
"""

from __future__ import annotations

import importlib
import importlib.util
import logging
import os
from pathlib import Path

from plugins.manifest import PluginManifest, PluginParameter
from plugins.categories import CATEGORIES, PluginCategoryDef

logger = logging.getLogger(__name__)


class PluginRegistry:
    """Registro central de plugins.

    Mantém plugins registrados por identificador, indexados por categoria.
    Valida manifestos antes de registrar e controla o carregamento de módulos.
    """

    def __init__(self) -> None:
        self._plugins: dict[str, PluginManifest] = {}
        self._modules: dict[str, object] = {}
        self._by_category: dict[str, list[str]] = {cat: [] for cat in CATEGORIES}

    def register(
        self,
        manifest: PluginManifest,
        module: object | None = None,
    ) -> None:
        """Registra um plugin no registro.

        Valida o manifesto e a categoria antes de aceitar o plugin.
        """
        if not isinstance(manifest, PluginManifest):
            raise TypeError("manifest must be a PluginManifest instance")
        if manifest.identifier in self._plugins:
            raise ValueError(f"plugin already registered: {manifest.identifier}")

        # Valida que a categoria existe.
        if manifest.category not in CATEGORIES:
            raise ValueError(f"unknown plugin category: {manifest.category}")

        # Valida parâmetros.
        for param in manifest.parameters:
            if not isinstance(param, PluginParameter):
                raise TypeError("all parameters must be PluginParameter instances")

        self._plugins[manifest.identifier] = manifest
        if module is not None:
            self._modules[manifest.identifier] = module
        self._by_category[manifest.category].append(manifest.identifier)

    def get_plugin(self, identifier: str) -> PluginManifest | None:
        return self._plugins.get(identifier)

    def get_module(self, identifier: str) -> object | None:
        return self._modules.get(identifier)

    def list_plugins(self) -> list[PluginManifest]:
        return list(self._plugins.values())

    def list_by_category(self, category: str) -> list[PluginManifest]:
        if category not in CATEGORIES:
            return []
        return [
            self._plugins[rid]
            for rid in self._by_category.get(category, [])
            if rid in self._plugins
        ]

    def categories(self) -> dict[str, PluginCategoryDef]:
        return dict(CATEGORIES)

    def category_def(self, category: str) -> PluginCategoryDef | None:
        return CATEGORIES.get(category)

    def list_categories(self) -> list[PluginCategoryDef]:
        return list(CATEGORIES.values())

    def plugin_count(self) -> int:
        return len(self._plugins)

    def load_from_module_path(
        self,
        module_path: str,
        identifier: str | None = None,
    ) -> PluginManifest:
        """Carrega um plugin de um caminho de módulo Python.

        O módulo deve expor:
          - MANIFEST: PluginManifest
          - run(params): função de execução que recebe parâmetros e retorna resultado

        Retorna o manifesto registrado.
        """
        spec = importlib.util.spec_from_file_location(identifier or module_path, module_path)
        if spec is None or spec.loader is None:
            raise ValueError(f"cannot load module from {module_path}")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)

        if not hasattr(module, "MANIFEST"):
            raise ValueError(f"module {module_path} does not expose MANIFEST")
        if not hasattr(module, "run"):
            raise ValueError(f"module {module_path} does not expose run function")

        manifest = module.MANIFEST
        self.register(manifest, module)
        return manifest

    def load_from_directory(self, directory: str) -> list[PluginManifest]:
        """Carrega todos os plugins de um diretório.

        Procura arquivos .py (exceto __init__.py) e carrega cada um como
        plugin. Um plugin com falha de carregamento não impede os demais, mas a
        falha é registrada em log (warning) com a evidência, nunca silenciada.
        """
        loaded: list[PluginManifest] = []
        dir_path = Path(directory)
        if not dir_path.is_dir():
            return loaded

        for path in sorted(dir_path.glob("*.py")):
            if path.name == "__init__.py":
                continue
            try:
                manifest = self.load_from_module_path(
                    str(path), identifier=path.stem
                )
                loaded.append(manifest)
            except Exception as exc:
                # Um plugin não carregável não impede os demais, mas a falha
                # NÃO é silenciada: fica registrada como evidência para o
                # operador (AGENTS.md §14: nunca ocultar erros de infraestrutura).
                # Exception exclui KeyboardInterrupt/SystemExit (BaseException),
                # que devem interromper a execução normalmente.
                logger.warning(
                    "plugin %s não carregado: %s: %s",
                    path.name,
                    type(exc).__name__,
                    exc or type(exc).__name__,
                )
        return loaded


# Instância global do registro.
registry = PluginRegistry()
