"""Tests for the plugin system (manifest, registry, engine)."""

import unittest
from unittest.mock import MagicMock

from plugins.manifest import PluginManifest, PluginParameter
from plugins.registry import PluginRegistry
from plugins.engine import (
    PluginEngine,
    PluginExecutionError,
    PluginPermissionError,
)
from plugins.categories import CATEGORIES, get_category


class PluginParameterTests(unittest.TestCase):
    def test_valid_parameter(self):
        param = PluginParameter(
            name="target",
            type="string",
            required=True,
            description="Target host",
        )
        self.assertEqual(param.name, "target")
        self.assertEqual(param.type, "string")
        self.assertTrue(param.required)

    def test_choice_parameter_requires_choices(self):
        with self.assertRaises(ValueError):
            PluginParameter(name="x", type="choice")

    def test_invalid_type_rejected(self):
        with self.assertRaises(ValueError):
            PluginParameter(name="x", type="invalid")


class PluginManifestTests(unittest.TestCase):
    def test_valid_manifest(self):
        manifest = PluginManifest(
            identifier="test.plugin",
            name="Test Plugin",
            version="1.0.0",
            author="Test Author",
            description="A test plugin",
            category="discovery",
            compatibility=">=1.0.0",
            execution_type="passive",
            result_format="json",
        )
        self.assertEqual(manifest.identifier, "test.plugin")
        self.assertEqual(manifest.category, "discovery")

    def test_invalid_category_rejected(self):
        with self.assertRaises(ValueError):
            PluginManifest(
                identifier="x",
                name="X",
                version="1.0",
                author="A",
                description="D",
                category="invalid",
                compatibility="1.0",
            )

    def test_invalid_execution_type_rejected(self):
        with self.assertRaises(ValueError):
            PluginManifest(
                identifier="x",
                name="X",
                version="1.0",
                author="A",
                description="D",
                category="discovery",
                compatibility="1.0",
                execution_type="invalid",
            )


class PluginRegistryTests(unittest.TestCase):
    def setUp(self):
        self.registry = PluginRegistry()

    def test_register_and_get(self):
        manifest = PluginManifest(
            identifier="test.plugin",
            name="Test Plugin",
            version="1.0.0",
            author="Test Author",
            description="A test plugin",
            category="discovery",
            compatibility=">=1.0.0",
        )
        self.registry.register(manifest)
        self.assertEqual(self.registry.get_plugin("test.plugin"), manifest)
        self.assertEqual(self.registry.plugin_count(), 1)

    def test_register_duplicate_identifier(self):
        manifest = PluginManifest(
            identifier="test.plugin",
            name="Test Plugin",
            version="1.0.0",
            author="Test Author",
            description="D",
            category="discovery",
            compatibility="1.0",
        )
        self.registry.register(manifest)
        with self.assertRaises(ValueError):
            self.registry.register(manifest)

    def test_register_unknown_category(self):
        # PluginManifest already rejects unknown categories at creation time.
        with self.assertRaises(ValueError):
            PluginManifest(
                identifier="x",
                name="X",
                version="1.0",
                author="A",
                description="D",
                category="invalid",
                compatibility="1.0",
            )

    def test_list_by_category(self):
        m1 = PluginManifest(
            identifier="p1", name="P1", version="1.0", author="A",
            description="D", category="discovery", compatibility="1.0",
        )
        m2 = PluginManifest(
            identifier="p2", name="P2", version="1.0", author="A",
            description="D", category="audit", compatibility="1.0",
        )
        self.registry.register(m1)
        self.registry.register(m2)
        discovery = self.registry.list_by_category("discovery")
        audit = self.registry.list_by_category("audit")
        self.assertEqual(len(discovery), 1)
        self.assertEqual(len(audit), 1)
        self.assertEqual(discovery[0].identifier, "p1")

    def test_list_categories(self):
        cats = self.registry.list_categories()
        names = {c.name for c in cats}
        self.assertIn("discovery", names)
        self.assertIn("audit", names)
        self.assertIn("vuln", names)
        self.assertIn("intrusive", names)


class PluginEngineTests(unittest.TestCase):
    def setUp(self):
        self.registry = PluginRegistry()
        self.engine = PluginEngine(self.registry)

    def _register_dummy_plugin(self, identifier="dummy.plugin"):
        manifest = PluginManifest(
            identifier=identifier,
            name="Dummy",
            version="1.0",
            author="Test",
            description="Dummy plugin",
            category="discovery",
            compatibility="1.0",
        )
        module = MagicMock()
        module.run = MagicMock(return_value={"result": "ok"})
        self.registry.register(manifest, module)
        return manifest, module

    def test_execute_passive_plugin(self):
        manifest, module = self._register_dummy_plugin()
        result = self.engine.execute("dummy.plugin", authorized=False)
        self.assertEqual(result, {"result": "ok"})
        module.run.assert_called_once_with({})

    def test_execute_with_params(self):
        manifest, module = self._register_dummy_plugin()
        manifest_with_params = PluginManifest(
            identifier="dummy.plugin",
            name="Dummy",
            version="1.0",
            author="Test",
            description="D",
            category="discovery",
            compatibility="1.0",
            parameters=(PluginParameter(name="target", type="string", required=True),),
        )
        # Re-register with params
        self.registry._plugins["dummy.plugin"] = manifest_with_params
        self.engine.execute("dummy.plugin", params={"target": "127.0.0.1"}, authorized=False)
        module.run.assert_called_once_with({"target": "127.0.0.1"})

    def test_execute_unknown_plugin(self):
        with self.assertRaises(PluginExecutionError):
            self.engine.execute("nonexistent.plugin")

    def test_execute_requires_authorization(self):
        manifest = PluginManifest(
            identifier="auth.plugin",
            name="Auth Plugin",
            version="1.0",
            author="Test",
            description="D",
            category="vuln",
            compatibility="1.0",
        )
        module = MagicMock()
        module.run = MagicMock(return_value="ok")
        self.registry.register(manifest, module)

        with self.assertRaises(PluginPermissionError):
            self.engine.execute("auth.plugin", authorized=False)

        result = self.engine.execute("auth.plugin", authorized=True)
        self.assertEqual(result, "ok")

    def test_execute_requires_permission(self):
        manifest = PluginManifest(
            identifier="perm.plugin",
            name="Perm Plugin",
            version="1.0",
            author="Test",
            description="D",
            category="discovery",
            compatibility="1.0",
            permissions=("network_scan",),
        )
        module = MagicMock()
        module.run = MagicMock(return_value="ok")
        self.registry.register(manifest, module)

        with self.assertRaises(PluginPermissionError):
            self.engine.execute("perm.plugin", authorized=True)

        result = self.engine.execute(
            "perm.plugin", authorized=True, granted_permissions=("network_scan",)
        )
        self.assertEqual(result, "ok")

    def test_execute_many(self):
        manifest1, module1 = self._register_dummy_plugin("plugin.one")
        manifest2, module2 = self._register_dummy_plugin("plugin.two")
        results = self.engine.execute_many(
            ["plugin.one", "plugin.two"],
            authorized=False,
        )
        self.assertEqual(results["plugin.one"], {"result": "ok"})
        self.assertEqual(results["plugin.two"], {"result": "ok"})


class PluginLoadFailureTests(unittest.TestCase):
    """Falhas de carregamento não devem ser silenciadas (AGENTS.md §14)."""

    def _write_plugin(self, directory: str, name: str, content: str) -> None:
        pathlib = __import__("pathlib").Path(directory)
        (pathlib / f"{name}.py").write_text(content, encoding="utf-8")

    def test_failed_plugin_does_not_block_others_and_is_logged(self):
        import logging
        import pathlib
        import tempfile

        from plugins.registry import PluginRegistry

        valid_plugin = (
            "from plugins.manifest import PluginManifest\n\n"
            "MANIFEST = PluginManifest(\n"
            '    identifier="test.ok", name="OK", version="1.0",\n'
            '    author="A", description="D", category="audit",\n'
            '    compatibility="1.0",\n'
            ")\n\n"
            "def run(params):\n"
            '    return "ok"\n'
        )
        broken_plugin = "def run(params)\n    return 'syntax error'\n"

        with tempfile.TemporaryDirectory() as tmp:
            self._write_plugin(tmp, "ok_plugin", valid_plugin)
            self._write_plugin(tmp, "broken_plugin", broken_plugin)

            registry = PluginRegistry()
            with self.assertLogs("plugins.registry", level="WARNING") as logs:
                loaded = registry.load_from_directory(tmp)

            # O plugin válido foi carregado apesar do quebrado.
            self.assertEqual(len(loaded), 1)
            self.assertEqual(loaded[0].identifier, "test.ok")
            # A falha foi registrada com evidência (não silenciada).
            self.assertTrue(
                any("broken_plugin" in message for message in logs.output),
                f"warning esperado para broken_plugin; obtido: {logs.output}",
            )

    def test_failed_plugin_does_not_raise(self):
        import tempfile

        from plugins.registry import PluginRegistry

        with tempfile.TemporaryDirectory() as tmp:
            self._write_plugin(tmp, "broken", "raise RuntimeError('boom')\n")
            registry = PluginRegistry()
            with self.assertLogs("plugins.registry", level="WARNING"):
                loaded = registry.load_from_directory(tmp)
            self.assertEqual(loaded, [])


if __name__ == "__main__":
    unittest.main()
