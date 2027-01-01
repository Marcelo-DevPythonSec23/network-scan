"""Testes do framework. Não são casos experimentais e não contam entre os 400."""

import copy
import unittest
from collections import Counter

from experiments import build_catalog, build_schemas, registry
from experiments.vocabulary import METRICS
from traffic.diagnostics import RULES


class CatalogTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = registry.load_cases()

    def test_exactly_400_unique_ids_50_per_group(self):
        self.assertEqual(len({case["id"] for case in self.cases}), 400)
        self.assertEqual(Counter(case["category"] for case in self.cases),
                         dict.fromkeys(registry.CATEGORIES, 50))

    def test_catalog_is_valid(self):
        self.assertEqual(registry.validate(self.cases), [])

    def test_every_operation_target_exists_in_the_code(self):
        self.assertEqual(registry.unresolved_targets(), [])

    def test_ids_keep_their_meaning(self):
        self.assertEqual(registry.lock_differences(self.cases), [])

    def test_generated_documents_are_in_sync(self):
        for path, text in build_schemas.outputs().items():
            self.assertEqual(path.read_text(encoding="utf-8"), text, path.name)
        path = registry.ROOT / "docs" / "TEST_CATALOG.md"
        self.assertEqual(path.read_text(encoding="utf-8"), build_catalog.catalog(self.cases))

    def test_diagnostic_rules_exist_and_cover_every_category(self):
        from experiments.cases.dbg import FAULTS, RULE_SCENARIOS
        self.assertEqual((len(RULE_SCENARIOS), len(FAULTS)), (35, 15))
        self.assertLessEqual(set(RULE_SCENARIOS), set(RULES))
        self.assertEqual({RULES[rule].category for rule in RULE_SCENARIOS},
                         {rule.category for rule in RULES.values()})

    def test_diagnostic_sample_covers_every_epistemic_status(self):
        from experiments.cases.dbg import RULE_SCENARIOS
        self.assertEqual({RULES[rule].status for rule in RULE_SCENARIOS},
                         {rule.status for rule in RULES.values()})

    def test_every_acceptance_metric_is_defined(self):
        used = {item[0] for case in self.cases for item in case["acceptance"]}
        self.assertLessEqual(used, set(METRICS))


class ValidatorDetectsDefects(unittest.TestCase):
    """Um validador que nunca reprova não valida nada."""

    def assert_reported(self, mutate, fragment):
        cases = copy.deepcopy(registry.load_cases())
        mutate(cases)
        problems = registry.validate(cases)
        self.assertTrue(any(fragment in item for item in problems), problems[:5])

    def test_missing_case(self):
        self.assert_reported(lambda c: c.pop(), "49 casos")

    def test_duplicated_id(self):
        self.assert_reported(lambda c: c[1].update(id=c[0]["id"]), "ID duplicado")

    def test_repeated_condition_under_another_id(self):
        def clone(cases):
            cases[1] = {**copy.deepcopy(cases[0]), "id": cases[1]["id"]}
        self.assert_reported(clone, "mesma operação")

    def test_unknown_operation_metric_and_truth(self):
        self.assert_reported(lambda c: c[0].update(operation="nada"), "operação desconhecida")
        self.assert_reported(lambda c: c[0]["acceptance"].append(["x.y", "==", 1]),
                             "métrica desconhecida")
        self.assert_reported(lambda c: c[0]["acceptance"].append(
            ["output.packets", "==", "fixture.inexistente"]), "não é fornecido")

    def test_wrong_fixture_parameters(self):
        self.assert_reported(lambda c: c[0]["input"]["params"].pop("segments"), "parâmetros")

    def test_schema_violations(self):
        self.assert_reported(lambda c: c[0].pop("objective"), "obrigatório")
        self.assert_reported(lambda c: c[0].update(timeout_seconds=0), "menor que")
        self.assert_reported(lambda c: c[0].update(extra=1), "não previsto")

    def test_changed_case_is_detected_by_the_lock(self):
        cases = copy.deepcopy(registry.load_cases())
        cases[0]["description"] += "!"
        self.assertEqual(registry.lock_differences(cases), [cases[0]["id"]])


if __name__ == "__main__":
    unittest.main()
