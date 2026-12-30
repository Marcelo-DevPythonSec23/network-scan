"""Engine de execução de plugins.

Executa plugins com controle de permissões, timeouts, limites de concorrência
e isolamento de falhas. Cada plugin executa em seu próprio contexto e erros
são tratados isoladamente para não afetar outros plugins.
"""

from __future__ import annotations

import concurrent.futures
import errno

from plugins.manifest import PluginManifest, PluginParameter
from plugins.categories import get_category, PluginCategoryDef
from plugins.registry import PluginRegistry, registry


class PluginExecutionError(Exception):
    """Erro na execução de um plugin."""


class PluginPermissionError(Exception):
    """Permissão insuficiente para executar o plugin."""


class PluginEngine:
    """Executa plugins com controle de segurança e limites operacionais.

    O engine valida permissões, aplica timeouts e limites de concorrência,
    e isola falhas de plugins individuais.
    """

    def __init__(self, registry_instance: PluginRegistry | None = None) -> None:
        self._registry = registry_instance or registry
        self._results: dict[str, object] = {}

    def list_available(self) -> list[PluginManifest]:
        return self._registry.list_plugins()

    def get_category_def(self, category: str) -> PluginCategoryDef | None:
        return self._registry.category_def(category)

    def _validate_permissions(
        self,
        manifest: PluginManifest,
        granted_permissions: tuple[str, ...],
        authorized: bool,
    ) -> None:
        """Valida se o plugin tem as permissões necessárias."""
        cat_def = get_category(manifest.category)
        if cat_def is None:
            raise PluginExecutionError(
                f"unknown category: {manifest.category}"
            )

        if cat_def.requires_authorization and not authorized:
            raise PluginPermissionError(
                f"plugin {manifest.identifier} requires explicit authorization "
                f"for category {manifest.category}"
            )

        # Verifica permissões declaradas no manifesto contra as concedidas.
        for perm in manifest.permissions:
            if perm not in granted_permissions:
                raise PluginPermissionError(
                    f"plugin {manifest.identifier} requires permission "
                    f"'{perm}' which is not granted"
                )

    def _validate_params(
        self,
        manifest: PluginManifest,
        params: dict[str, object],
    ) -> None:
        """Valida parâmetros de entrada contra o manifesto."""
        param_defs = {p.name: p for p in manifest.parameters}

        # Parâmetros obrigatórios devem estar presentes.
        for param in manifest.parameters:
            if param.required and param.name not in params:
                if param.default is None:
                    raise PluginExecutionError(
                        f"required parameter '{param.name}' not provided"
                    )

        # Parâmetros fornecidos devem existir no manifesto e ter tipo válido.
        for name, value in params.items():
            if name not in param_defs:
                raise PluginExecutionError(
                    f"unknown parameter '{name}' for plugin {manifest.identifier}"
                )
            param_def = param_defs[name]
            self._check_param_type(param_def, value)

    def _check_param_type(self, param: PluginParameter, value: object) -> None:
        if value is None:
            if param.required and param.default is None:
                raise PluginExecutionError(
                    f"required parameter '{param.name}' cannot be None"
                )
            return
        if param.type == "string" and not isinstance(value, str):
            raise PluginExecutionError(
                f"parameter '{param.name}' must be a string"
            )
        if param.type == "integer" and not isinstance(value, int):
            raise PluginExecutionError(
                f"parameter '{param.name}' must be an integer"
            )
        if param.type == "boolean" and not isinstance(value, bool):
            raise PluginExecutionError(
                f"parameter '{param.name}' must be a boolean"
            )
        if param.type == "choice" and value not in param.choices:
            raise PluginExecutionError(
                f"parameter '{param.name}' must be one of {param.choices}"
            )

    def _apply_defaults(
        self,
        manifest: PluginManifest,
        params: dict[str, object],
    ) -> dict[str, object]:
        """Aplica valores padrão aos parâmetros não fornecidos."""
        result = dict(params)
        for param in manifest.parameters:
            if param.name not in result and param.default is not None:
                result[param.name] = param.default
        return result

    def _get_timeout(
        self,
        manifest: PluginManifest,
        params: dict[str, object],
    ) -> float:
        cat_def = get_category(manifest.category)
        if cat_def is None:
            return 30.0
        user_timeout = params.get("timeout")
        if user_timeout is not None:
            if not isinstance(user_timeout, (int, float, str)):
                return cat_def.default_timeout
            try:
                timeout = float(user_timeout)
            except (TypeError, ValueError):
                return cat_def.default_timeout
            if not 0.0 < timeout <= cat_def.max_timeout:
                return cat_def.default_timeout
            return timeout
        return cat_def.default_timeout

    def execute(
        self,
        identifier: str,
        params: dict[str, object] | None = None,
        authorized: bool = False,
        granted_permissions: tuple[str, ...] = (),
        timeout: float | None = None,
    ) -> object:
        """Executa um plugin com controle de segurança.

        Args:
            identifier: Identificador do plugin.
            params: Parâmetros de entrada.
            authorized: Se o operador está autorizado para verificações intrusivas.
            granted_permissions: Permissões concedidas ao plugin.
            timeout: Timeout customizado (substitui o da categoria).

        Returns:
            Resultado da execução do plugin.

        Raises:
            PluginExecutionError: Se o plugin não existir ou falhar na validação.
            PluginPermissionError: Se não houver permissão para executar.
            TimeoutError: Se o plugin exceder o timeout.
        """
        params = params or {}
        manifest = self._registry.get_plugin(identifier)
        if manifest is None:
            raise PluginExecutionError(f"plugin not found: {identifier}")

        module = self._registry.get_module(identifier)
        if module is None:
            raise PluginExecutionError(
                f"plugin {identifier} has no loadable module"
            )

        # Valida permissões.
        self._validate_permissions(manifest, granted_permissions, authorized)

        # Valida parâmetros.
        self._validate_params(manifest, params)

        # Aplica defaults.
        params = self._apply_defaults(manifest, params)

        # Determina timeout.
        cat_def = get_category(manifest.category)
        effective_timeout = (
            timeout
            if timeout is not None
            else (cat_def.default_timeout if cat_def else 30.0)
        )
        max_timeout = cat_def.max_timeout if cat_def else 300.0
        if not 0.0 < effective_timeout <= max_timeout:
            effective_timeout = cat_def.default_timeout if cat_def else 30.0

        # Executa com timeout e isolamento de falhas.
        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
                plugin_run = getattr(module, "run")
                future = executor.submit(plugin_run, params)
                result = future.result(timeout=effective_timeout)
        except concurrent.futures.TimeoutError:
            raise PluginExecutionError(
                f"plugin {identifier} exceeded timeout {effective_timeout}s"
            ) from None
        except concurrent.futures.CancelledError:
            raise PluginExecutionError(
                f"plugin {identifier} was cancelled"
            ) from None
        except OSError as exc:
            if exc.errno in {errno.EMFILE, errno.ENFILE}:
                raise
            raise PluginExecutionError(
                f"plugin {identifier} failed: {type(exc).__name__}: {exc}"
            ) from exc
        except Exception as exc:
            raise PluginExecutionError(
                f"plugin {identifier} failed: {type(exc).__name__}: {exc}"
            ) from exc

        self._results[identifier] = result
        return result

    def execute_many(
        self,
        plugin_ids: list[str],
        params_by_plugin: dict[str, dict[str, object]] | None = None,
        authorized: bool = False,
        granted_permissions: tuple[str, ...] = (),
        max_concurrency: int = 10,
    ) -> dict[str, object]:
        """Executa múltiplos plugins com concorrência controlada.

        Retorna um dicionário identificador -> resultado (ou exceção).
        """
        params_by_plugin = params_by_plugin or {}
        results: dict[str, object] = {}

        with concurrent.futures.ThreadPoolExecutor(
            max_workers=max_concurrency
        ) as executor:
            futures = {}
            for pid in plugin_ids:
                params = params_by_plugin.get(pid, {})
                futures[executor.submit(self.execute, pid, params, authorized, granted_permissions)] = pid

            for future in concurrent.futures.as_completed(futures):
                pid = futures[future]
                try:
                    results[pid] = future.result()
                except Exception as exc:
                    results[pid] = exc

        return results
