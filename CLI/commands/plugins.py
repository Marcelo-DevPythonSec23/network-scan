"""Handler do comando ``plugins`` (EVO-015 Etapa I)."""

from __future__ import annotations

from CLI.engine import FILE_DESCRIPTOR_ERROR
from plugins.engine import PluginEngine
from plugins.engine import PluginExecutionError
from plugins.engine import PluginPermissionError
import argparse
import errno
import json
from plugins.registry import registry as plugin_registry
import sys




def _parse_plugin_params(param_list: list[str]) -> dict[str, object]:
    """Parse --param KEY=VALUE into a dict with type inference."""
    params: dict[str, object] = {}
    for item in param_list:
        if "=" not in item:
            raise PluginExecutionError(
                f"invalid parameter format '{item}'; expected KEY=VALUE"
            )
        key, value = item.split("=", 1)
        key = key.strip()
        value = value.strip()
        # Type inference: boolean, integer, or string.
        if value.lower() in {"true", "false"}:
            params[key] = value.lower() == "true"
        else:
            try:
                params[key] = int(value)
            except ValueError:
                params[key] = value
    return params




def run_plugins(args: argparse.Namespace) -> int:
    """List, inspect or run plugins."""
    engine = PluginEngine(plugin_registry)
    subcommand = getattr(args, "plugin_command", None)

    if subcommand == "categories":
        cats = plugin_registry.list_categories()
        output_format = getattr(args, "format", "text")
        if output_format == "json":
            import json

            data = [
                {
                    "name": c.name,
                    "title": c.title,
                    "description": c.description,
                    "requires_authorization": c.requires_authorization,
                    "requires_confirmation": c.requires_confirmation,
                    "max_concurrent": c.max_concurrent,
                    "default_timeout": c.default_timeout,
                    "max_timeout": c.max_timeout,
                }
                for c in cats
            ]
            print(json.dumps(data, ensure_ascii=False, indent=2))
        else:
            for c in cats:
                auth = "auth-required" if c.requires_authorization else "open"
                confirm = " (confirmation required)" if c.requires_confirmation else ""
                print(
                    f"{c.name}: {c.title} [{auth}{confirm}] "
                    f"(max concurrency={c.max_concurrent}, "
                    f"timeout={c.default_timeout}s-{c.max_timeout}s)"
                )
        return 0

    if subcommand == "list":
        category = getattr(args, "category", None)
        if category:
            plugins = plugin_registry.list_by_category(category)
        else:
            plugins = plugin_registry.list_plugins()
        output_format = getattr(args, "format", "text")
        if output_format == "json":
            import json

            data = [
                {
                    "identifier": p.identifier,
                    "name": p.name,
                    "version": p.version,
                    "author": p.author,
                    "category": p.category,
                    "execution_type": p.execution_type,
                    "description": p.description,
                }
                for p in plugins
            ]
            print(json.dumps(data, ensure_ascii=False, indent=2))
        else:
            for p in plugins:
                cat_def = plugin_registry.category_def(p.category)
                auth = (
                    "auth-required"
                    if cat_def and cat_def.requires_authorization
                    else "open"
                )
                print(
                    f"{p.identifier} ({p.name} v{p.version}) [{p.category}] "
                    f"[{auth}] - {p.description}"
                )
        return 0

    if subcommand == "run":
        identifier = args.identifier
        try:
            params = _parse_plugin_params(getattr(args, "param", []))
        except PluginExecutionError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

        authorized = getattr(args, "authorized", False)
        permissions = tuple(getattr(args, "permission", []))
        timeout = getattr(args, "timeout", None)
        output_format = getattr(args, "format", "text")
        verbose = getattr(args, "verbose", False)

        try:
            result = engine.execute(
                identifier,
                params=params,
                authorized=authorized,
                granted_permissions=permissions,
                timeout=timeout,
            )
        except PluginPermissionError as exc:
            print(f"error: permission denied: {exc}", file=sys.stderr)
            return 2
        except PluginExecutionError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        except OSError as exc:
            if exc.errno in {errno.EMFILE, errno.ENFILE}:
                print(FILE_DESCRIPTOR_ERROR, file=sys.stderr)
                return 1
            print(f"error: {exc}", file=sys.stderr)
            return 2

        if output_format == "json":
            import json

            print(
                json.dumps(
                    {
                        "plugin": identifier,
                        "result": result,
                    },
                    ensure_ascii=False,
                    indent=2,
                    default=str,
                )
            )
        else:
            print(f"Plugin {identifier} result:")
            if verbose:
                print(result)
            else:
                print(str(result)[:500])
        return 0

    # No subcommand specified: show help.
    print("error: plugin subcommand required (list, categories, run)", file=sys.stderr)
    return 2
