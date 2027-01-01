import unittest

from experiments.schema_validation import load_schema, validate_instance


class SchemaValidationTests(unittest.TestCase):
    def test_unsupported_keyword_is_an_error(self):
        with self.assertRaises(ValueError):
            validate_instance(1, {"maximum": 2})

    def test_bool_is_not_a_number_and_nan_is_rejected(self):
        for value in (True, float("nan"), float("inf")):
            self.assertTrue(validate_instance(value, {"type": "number"}), value)

    def test_sample_record(self):
        schema = load_schema("sample")
        sample = {"run_id": "r1", "t_monotonic_ns": 1, "metric": "rss", "value": None,
                  "unit": "bytes", "source": "/proc/self/status"}
        self.assertEqual(validate_instance(sample, schema), [])
        self.assertTrue(validate_instance({**sample, "unit": "MB"}, schema))
        self.assertTrue(validate_instance({**sample, "inventado": 1}, schema))


if __name__ == "__main__":
    unittest.main()
