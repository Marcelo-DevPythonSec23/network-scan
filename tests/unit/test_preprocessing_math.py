"""Matemática do pré-processamento: valores de referência, bordas e propriedades."""

import math
import random
import statistics
import unittest

from preprocessing.base import CLIPPED, OUT_OF_RANGE, Transformer, algorithms, create, register
from preprocessing.errors import NotFittedError, PreprocessingError
from preprocessing.scalers import MinMaxScaler, RobustScaler, StandardScaler
from preprocessing.statistics import Samples, Welford, quantile
from preprocessing.transforms import Log1p

try:
    import numpy
    from sklearn import preprocessing as reference
except ImportError:  # referência independente opcional
    numpy = reference = None

SCALERS = (StandardScaler, RobustScaler, MinMaxScaler)


def datasets():
    rng = random.Random(7)
    return {
        "uniforme": [rng.uniform(-50, 50) for _ in range(501)],
        "assimétrica": [rng.paretovariate(1.2) for _ in range(500)],
        "lognormal": [rng.lognormvariate(8, 3) for _ in range(500)],
        "muitos_zeros": [0.0] * 90 + [rng.uniform(1, 9) for _ in range(10)],
        "outlier": [10.0, 11.0, 12.0, 13.0, 14.0, 1e9],
        "repetidos": [1.0, 1.0, 2.0, 2.0, 2.0, 3.0],
        "constante": [4.25] * 40,
        "deslocada": [1e9 + rng.random() for _ in range(300)],
        "minúsculos": [rng.uniform(1, 2) * 1e-100 for _ in range(100)],
        "enormes": [rng.uniform(1, 2) * 1e100 for _ in range(100)],
        "um_valor": [3.0],
    }


class Log1pTests(unittest.TestCase):
    def setUp(self):
        self.log = Log1p()

    def test_reference_values(self):
        for value, expected in ((0, 0.0), (1, math.log(2)), (math.e - 1, 1.0),
                                (9999, math.log(10000)), (1e-15, 9.999999999999995e-16)):
            self.assertAlmostEqual(self.log.transform(value), expected, delta=abs(expected) * 1e-15)

    def test_precision_near_zero_beats_naive_formula(self):
        self.assertEqual(self.log.transform(1e-300), 1e-300)
        self.assertEqual(math.log(1 + 1e-300), 0.0)

    def test_monotonic(self):
        values = [0, 1e-300, 1e-9, 0.5, 1, 2, 1500, 1e6, 2**53, 1e300, 1.7e308]
        results = [self.log.transform(value) for value in values]
        self.assertEqual(results, sorted(results))
        self.assertEqual(len(set(results)), len(results))

    def test_round_trip(self):
        for value in (0.0, 1e-300, 1e-9, 0.1, 1.0, 65535.0, 1e12, 2.0**53, 1e100, 1e300):
            back = self.log.inverse(self.log.transform(value))
            self.assertTrue(math.isclose(back, value, rel_tol=1e-12), (value, back))

    def test_rejects_invalid(self):
        for value in (-1, -1e-12, -0.5, math.nan, math.inf, -math.inf, "1", None, True,
                      2**53 + 1, 10**400):
            with self.assertRaises(PreprocessingError, msg=repr(value)):
                self.log.transform(value)

    def test_negative_zero_is_zero(self):
        self.assertEqual(self.log.transform(-0.0), 0.0)

    def test_inverse_limits(self):
        self.assertEqual(self.log.inverse(-1e-12), 0.0)
        for value in (-0.1, 800.0, math.nan):
            with self.assertRaises(PreprocessingError):
                self.log.inverse(value)


class StatisticsTests(unittest.TestCase):
    def test_welford_matches_statistics_module(self):
        for name, data in datasets().items():
            stats = Welford()
            for value in data:
                stats.add(value)
            self.assertTrue(math.isclose(stats.mean, statistics.fmean(data), rel_tol=1e-12), name)
            expected = statistics.pvariance(data)
            self.assertTrue(math.isclose(stats.variance(), expected, rel_tol=1e-6, abs_tol=0.0),
                            (name, stats.variance(), expected))
            if len(data) > 1:
                self.assertTrue(math.isclose(stats.variance(1), statistics.variance(data),
                                             rel_tol=1e-6), name)

    def test_variance_needs_enough_values(self):
        with self.assertRaises(NotFittedError):
            Welford().variance()

    def test_rejected_value_does_not_change_state(self):
        stats = Welford()
        stats.add(1.0)
        with self.assertRaises(PreprocessingError):
            stats.add(1e308)
        self.assertEqual((stats.count, stats.mean, stats.maximum), (1, 1.0, 1.0))

    def test_quantiles_match_statistics_module(self):
        for name, data in datasets().items():
            if len(data) < 2:
                continue
            expected = statistics.quantiles(data, n=4, method="inclusive")
            ordered = sorted(data)
            for fraction, value in zip((0.25, 0.5, 0.75), expected):
                self.assertTrue(math.isclose(quantile(ordered, fraction), value, rel_tol=1e-12),
                                (name, fraction))

    def test_quantile_extremes(self):
        self.assertEqual(quantile([1.0, 2.0, 4.0], 0), 1.0)
        self.assertEqual(quantile([1.0, 2.0, 4.0], 1), 4.0)
        for arguments in (([], 0.5), ([1.0], 1.5)):
            with self.assertRaises(PreprocessingError):
                quantile(*arguments)

    def test_sample_limit_fails_instead_of_approximating(self):
        samples = Samples(3)
        for value in (1.0, 2.0, 3.0):
            samples.add(value)
        with self.assertRaisesRegex(PreprocessingError, "max_samples"):
            samples.add(4.0)


class ScalerPropertyTests(unittest.TestCase):
    def test_standard_output_has_zero_mean_unit_deviation(self):
        for name, data in datasets().items():
            if len(set(data)) < 2 or name == "minúsculos":
                continue
            for ddof, spread in ((0, statistics.pstdev), (1, statistics.stdev)):
                scaler = StandardScaler(ddof).fit(data)
                output = [scaler.transform(value) for value in data]
                # Limitação documentada: com deslocamento ~1e9 o arredondamento da
                # média (ulp ~1e-7) dividido por um desvio ~0,3 aparece na saída.
                delta = 1e-5 if name == "deslocada" else 1e-9
                self.assertAlmostEqual(statistics.fmean(output), 0.0, delta=delta, msg=name)
                self.assertAlmostEqual(spread(output), 1.0, delta=delta, msg=name)

    def test_robust_centres_on_median_and_scales_by_iqr(self):
        scaler = RobustScaler().fit([1, 2, 3, 4, 5, 6, 7, 8, 1000])
        params = scaler.params()
        self.assertEqual((params["q1"], params["median"], params["q3"]), (3.0, 5.0, 7.0))
        self.assertEqual(scaler.transform(5), 0.0)
        self.assertEqual(scaler.transform(7), 0.5)
        self.assertEqual(scaler.transform(1000), 248.75)  # extremo preservado

    def test_robust_is_insensitive_to_an_outlier(self):
        base = list(range(100))
        clean, dirty = RobustScaler().fit(base), RobustScaler().fit([*base[:-1], 10**9])
        self.assertEqual(clean.params()["scale"], dirty.params()["scale"])

    def test_minmax_respects_the_target_range(self):
        for low, high in ((0, 1), (-1, 1), (10, 20), (-1.1, 0.3)):
            for name, data in datasets().items():
                scaler = MinMaxScaler([low, high]).fit(data)
                output = [scaler.transform(value) for value in data]
                slack = (high - low) * 1e-9
                self.assertTrue(all(low - slack <= item <= high + slack for item in output), name)
                if len(set(data)) > 1:
                    self.assertAlmostEqual(min(output), low, delta=slack)
                    self.assertAlmostEqual(max(output), high, delta=slack)

    def test_inverse_recovers_values(self):
        for cls in SCALERS:
            for name, data in datasets().items():
                scaler = cls().fit(data)
                magnitude = max(map(abs, data))
                for value in [*data, max(data) * 2 + 1, 0.0]:
                    back = scaler.inverse(scaler.transform(value))
                    self.assertTrue(
                        math.isclose(back, value, rel_tol=1e-9, abs_tol=magnitude * 1e-9),
                        (cls.name, name, value, back))

    def test_constant_data_divides_by_one(self):
        for cls, expected, moved in ((StandardScaler, 0.0, 3.0), (RobustScaler, 0.0, 3.0),
                                     (MinMaxScaler, 0.0, 3.0)):
            scaler = cls().fit([5.0] * 10)
            self.assertTrue(scaler.constant)
            self.assertEqual(scaler.transform(5), expected)
            self.assertEqual(scaler.transform(8), moved)
            self.assertEqual(scaler.inverse(moved), 8.0)

    def test_zero_iqr_without_constant_data(self):
        scaler = RobustScaler().fit([0] * 90 + [7] * 10)
        self.assertTrue(scaler.constant)
        self.assertEqual(scaler.transform(7), 7.0)

    def test_variance_lost_to_underflow_is_an_error(self):
        with self.assertRaisesRegex(PreprocessingError, "precisão"):
            StandardScaler().fit([1e-200, 2e-200])

    def test_overflow_is_an_error(self):
        with self.assertRaises(PreprocessingError):
            StandardScaler().fit([1e308, -1e308])
        with self.assertRaises(PreprocessingError):
            MinMaxScaler().fit([1e308, -1e308])

    def test_missing_and_invalid_are_rejected(self):
        for cls in SCALERS:
            for value in (None, math.nan, math.inf, "3", False):
                with self.assertRaises(PreprocessingError):
                    cls().partial_fit(value)

    def test_use_before_fit(self):
        for cls in SCALERS:
            with self.assertRaises(NotFittedError):
                cls().transform(1)
            with self.assertRaises(NotFittedError):
                cls().fit([])

    def test_incremental_equals_batch_and_is_deterministic(self):
        data = datasets()["lognormal"]
        for cls in SCALERS:
            batch = cls().fit(data)
            chunked = cls()
            for start in range(0, len(data), 64):
                for value in data[start:start + 64]:
                    chunked.partial_fit(value)
                chunked.finalize()  # parâmetros intermediários não atrapalham
            self.assertEqual(batch.params(), chunked.params(), cls.name)
            self.assertEqual(batch.params(), cls().fit(data).params())

    def test_order_does_not_change_exact_parameters(self):
        data = datasets()["assimétrica"]
        for cls in (RobustScaler, MinMaxScaler):
            self.assertEqual(cls().fit(data).params(), cls().fit(data[::-1]).params())

    def test_params_reload_to_same_results(self):
        data = datasets()["uniforme"]
        for cls in SCALERS:
            fitted = cls().fit(data)
            loaded = create(cls.name, fitted.options())
            loaded.load(fitted.params())
            self.assertEqual([loaded.transform(v) for v in data],
                             [fitted.transform(v) for v in data])

    def test_load_rejects_incoherent_params(self):
        for cls, key, bad in ((StandardScaler, "scale", 0.0), (StandardScaler, "m2", -1.0),
                              (RobustScaler, "q1", 99.0), (RobustScaler, "quantile_method", "x"),
                              (MinMaxScaler, "min", 99.0), (MinMaxScaler, "count", 0),
                              (StandardScaler, "constant", 1)):
            params = cls().fit([1, 2, 3]).params()
            params[key] = bad
            with self.assertRaises(PreprocessingError, msg=(cls.name, key)):
                cls().load(params)


class MinMaxPolicyTests(unittest.TestCase):
    def scaler(self, policy):
        return MinMaxScaler(out_of_range=policy).fit([10, 20])

    def test_keep_extrapolates_and_flags(self):
        self.assertEqual(self.scaler("keep").apply(30), (2.0, (OUT_OF_RANGE,)))
        self.assertEqual(self.scaler("keep").apply(0), (-1.0, (OUT_OF_RANGE,)))
        self.assertEqual(self.scaler("keep").apply(15), (0.5, ()))

    def test_clip_flags_the_loss(self):
        self.assertEqual(self.scaler("clip").apply(30), (1.0, (OUT_OF_RANGE, CLIPPED)))

    def test_error(self):
        with self.assertRaisesRegex(PreprocessingError, "intervalo"):
            self.scaler("error").transform(30)

    def test_invalid_configuration(self):
        for options in ({"feature_range": [1, 1]}, {"feature_range": [2, 1]},
                        {"feature_range": [0]}, {"feature_range": [0, math.inf]},
                        {"out_of_range": "drop"}, {"unknown": 1}):
            with self.assertRaises(PreprocessingError, msg=options):
                create("minmax", options)
        with self.assertRaises(PreprocessingError):
            create("standard", {"ddof": 2})


class ExtensionTests(unittest.TestCase):
    def test_registry(self):
        self.assertEqual(list(algorithms()), ["log1p", "minmax", "robust", "standard"])
        with self.assertRaisesRegex(PreprocessingError, "desconhecido"):
            create("__import__")

    def test_duplicate_name_is_refused(self):
        class Impostor(Transformer):
            name = "log1p"

        with self.assertRaises(PreprocessingError):
            register(Impostor)


class RegressionTests(unittest.TestCase):
    """Valores fixados: mudar qualquer um exige subir a versão do algoritmo."""

    DATA = [0, 1, 1, 2, 3, 5, 8, 13, 21, 1000]

    def test_pinned_outputs(self):
        # Conferidos de forma independente com NumPy 2 e scikit-learn.
        pinned = {
            "log1p": [0.0, 2.1972245773362196, 6.90875477931522],
            "standard": [-0.3533765741350192, -0.3265548227775225, 2.99934234555207],
            "robust": [-0.38095238095238093, 0.38095238095238093, 94.85714285714286],
            "minmax": [0.0, 0.008, 1.0],
        }
        for name, expected in pinned.items():
            scaler = create(name).fit(self.DATA)
            actual = [scaler.transform(value) for value in (0, 8, 1000)]
            for got, want in zip(actual, expected):
                self.assertTrue(math.isclose(got, want, rel_tol=1e-12), (name, actual))
            self.assertEqual(scaler.version, 1)


@unittest.skipUnless(reference, "numpy e scikit-learn não instalados")
class SklearnReferenceTests(unittest.TestCase):
    def test_against_scikit_learn(self):
        pairs = ((StandardScaler, reference.StandardScaler),
                 (RobustScaler, reference.RobustScaler),
                 (MinMaxScaler, reference.MinMaxScaler))
        for name, data in datasets().items():
            # O scikit-learn trata magnitudes minúsculas como constantes.
            if name in ("minúsculos", "um_valor"):
                continue
            column = numpy.array(data).reshape(-1, 1)
            logs = numpy.log1p(numpy.abs(column))
            for value, expected in zip(numpy.abs(column)[:, 0], logs[:, 0]):
                self.assertTrue(math.isclose(Log1p().transform(float(value)), expected,
                                             rel_tol=1e-15), name)
            for ours, theirs in pairs:
                expected = theirs().fit_transform(column)[:, 0]
                scaler = ours().fit(data)
                actual = numpy.array([scaler.transform(value) for value in data])
                # Em "deslocada" o próprio cancelamento limita a concordância.
                tolerance = 1e-5 if name == "deslocada" else 1e-9
                self.assertTrue(numpy.allclose(actual, expected, rtol=tolerance, atol=tolerance),
                                (ours.name, name, float(numpy.abs(actual - expected).max())))


if __name__ == "__main__":
    unittest.main()
