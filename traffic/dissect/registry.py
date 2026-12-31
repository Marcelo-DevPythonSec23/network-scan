"""Registro de dissectors, preferências do operador e carga de plugins."""

from __future__ import annotations

import hashlib
import importlib.util
import os
import re
import stat
from typing import Callable, Iterable

from traffic.dissect.base import TABLES, Binding, Dissector

_NAME = re.compile(r"[a-z][a-z0-9_]{0,31}\Z")


class PluginError(Exception):
    """Dissector externo que não pode ser carregado ou registrado."""


class Registry:
    """Associa chaves de despacho a dissectors.

    A ordem de decisão é: ``decode_as`` do operador, porta/protocolo declarado e,
    por fim, heurísticas na ordem de registro.
    """

    def __init__(self) -> None:
        self._by_name: dict[str, Dissector] = {}
        self._tables: dict[str, dict[int, str]] = {table: {} for table in TABLES}
        self._overrides: dict[str, dict[int, str]] = {table: {} for table in TABLES}
        self._disabled: set[str] = set()

    def register(self, dissector: Dissector, *, replace: bool = False) -> None:
        name = dissector.protocol
        if not isinstance(name, str) or not _NAME.match(name):
            raise PluginError(f"nome de protocolo inválido: {name!r}")
        if name in self._by_name and not replace:
            raise PluginError(f"já existe um dissector para {name!r} (use replace=True)")
        for binding in dissector.bindings:
            table, key = binding
            if table not in self._tables:
                raise PluginError(f"{name}: tabela desconhecida {table!r}")
            if not isinstance(key, int) or not 0 <= key <= 0xFFFFFFFF:
                raise PluginError(f"{name}: chave inválida em {table}: {key!r}")
            owner = self._tables[table].get(key)
            if owner is not None and owner != name and not replace:
                raise PluginError(f"{name}: {table} {key} já pertence a {owner!r} "
                                  "(use replace=True ou decode_as)")
        if name in self._by_name:
            for entries in self._tables.values():
                for key in [key for key, owner in entries.items() if owner == name]:
                    del entries[key]
        self._by_name[name] = dissector
        for table, key in dissector.bindings:
            self._tables[table][key] = name

    def decode_as(self, table: str, key: int, protocol: str) -> None:
        """Força um protocolo para uma chave, acima de qualquer declaração."""
        if table not in self._tables:
            raise PluginError(f"tabela desconhecida: {table!r}")
        if protocol not in self._by_name:
            raise PluginError(f"decode_as: protocolo desconhecido {protocol!r}")
        self._overrides[table][key] = protocol

    def disable(self, protocol: str) -> None:
        if protocol not in self._by_name:
            raise PluginError(f"não é possível desativar protocolo desconhecido {protocol!r}")
        self._disabled.add(protocol)

    def find(self, bindings: Iterable[Binding]) -> Dissector | None:
        """Primeiro dissector ativo; ``decode_as`` vence em qualquer posição."""
        bindings = tuple(bindings)
        chosen = self.forced(bindings)
        if chosen is not None:
            return chosen
        for table, key in bindings:
            name = self._tables[table].get(key)
            if name is not None and name not in self._disabled:
                return self._by_name[name]
        return None

    def forced(self, bindings: Iterable[Binding]) -> Dissector | None:
        """Somente o que o operador determinou com ``decode_as``."""
        for table, key in bindings:
            name = self._overrides[table].get(key)
            if name is not None and name not in self._disabled:
                return self._by_name[name]
        return None

    def heuristic(self, data: bytes, accept: Callable[[Dissector], bool]) -> Dissector | None:
        for name, dissector in self._by_name.items():
            if name in self._disabled or not accept(dissector):
                continue
            try:
                if dissector.matches(data):
                    return dissector
            except Exception:  # heurística defeituosa equivale a "não reconheço"
                continue
        return None

    def get(self, protocol: str) -> Dissector | None:
        return None if protocol in self._disabled else self._by_name.get(protocol)

    def describe(self) -> list[dict]:
        rows = []
        for name in sorted(self._by_name):
            row = self._by_name[name].describe()
            row["enabled"] = name not in self._disabled
            row["decode_as"] = [
                {"table": table, "key": key}
                for table, entries in self._overrides.items()
                for key, owner in entries.items() if owner == name
            ]
            rows.append(row)
        return rows

    def load_plugin(self, path: str) -> None:
        """Executa um arquivo Python que define ``register(registry)``.

        É código arbitrário com os privilégios do processo: só carregue arquivos
        nos quais confia. Arquivos graváveis por qualquer usuário são recusados.
        """
        path = os.path.abspath(path)
        try:
            info = os.stat(path)
        except OSError as exc:
            raise PluginError(f"plugin inacessível: {exc}") from exc
        if not stat.S_ISREG(info.st_mode):
            raise PluginError(f"plugin não é um arquivo regular: {path}")
        if info.st_mode & stat.S_IWOTH:
            raise PluginError(f"plugin gravável por qualquer usuário: {path}")
        name = "traffic_plugin_" + hashlib.sha256(path.encode()).hexdigest()[:16]
        spec = importlib.util.spec_from_file_location(name, path)
        if spec is None or spec.loader is None:
            raise PluginError(f"plugin não reconhecido como Python: {path}")
        module = importlib.util.module_from_spec(spec)
        try:
            spec.loader.exec_module(module)
            hook = getattr(module, "register", None)
            if not callable(hook):
                raise PluginError(f"{path}: falta a função register(registry)")
            hook(self)
        except PluginError:
            raise
        except Exception as exc:
            raise PluginError(f"{path}: {type(exc).__name__}: {exc}") from exc
