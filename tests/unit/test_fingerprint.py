"""Unit tests for remote operating-system evidence and fingerprint models."""

import unittest

from fingerprint.OS import OSEvidence, OSFingerprint


class OSEvidenceTests(unittest.TestCase):
    def test_valid_evidence_creation(self):
        evidence = OSEvidence(method="tcp_syn_ack", observation="ttl=64,window=65535")
        self.assertEqual(evidence.method, "tcp_syn_ack")
        self.assertEqual(evidence.observation, "ttl=64,window=65535")

    def test_empty_or_whitespace_method_is_rejected(self):
        for invalid in ("", "   ", "\t\n"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                OSEvidence(method=invalid, observation="ttl=64")

    def test_non_string_method_is_rejected(self):
        for invalid in (123, None, ["tcp"]):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                OSEvidence(method=invalid, observation="ttl=64")  # type: ignore[arg-type]

    def test_empty_or_whitespace_observation_is_rejected(self):
        for invalid in ("", "   ", "\t\n"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                OSEvidence(method="tcp", observation=invalid)

    def test_non_string_observation_is_rejected(self):
        for invalid in (123, None, {"ttl": 64}):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                OSEvidence(method="tcp", observation=invalid)  # type: ignore[arg-type]


class OSFingerprintTests(unittest.TestCase):
    def test_default_unknown_status_with_valid_target(self):
        fp = OSFingerprint(target="192.0.2.1")
        self.assertEqual(fp.target, "192.0.2.1")
        self.assertEqual(fp.status, "unknown")
        self.assertIsNone(fp.family)
        self.assertIsNone(fp.name)
        self.assertIsNone(fp.confidence)
        self.assertEqual(fp.evidence, ())

    def test_empty_or_whitespace_target_is_rejected(self):
        for invalid in ("", "   ", "\t\n"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                OSFingerprint(target=invalid)

    def test_non_string_target_is_rejected(self):
        for invalid in (123, None, ["192.0.2.1"]):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                OSFingerprint(target=invalid)  # type: ignore[arg-type]

    def test_unsupported_status_is_rejected(self):
        with self.assertRaises(ValueError):
            OSFingerprint(target="192.0.2.1", status="guessed")  # type: ignore[arg-type]

    def test_non_osevidence_in_evidence_raises_type_error(self):
        with self.assertRaises(TypeError):
            OSFingerprint(target="192.0.2.1", evidence=("not_evidence",))  # type: ignore[arg-type]

    def test_unknown_status_rejects_candidate_or_confidence(self):
        with self.assertRaises(ValueError):
            OSFingerprint(target="192.0.2.1", status="unknown", family="Linux")
        with self.assertRaises(ValueError):
            OSFingerprint(target="192.0.2.1", status="unknown", name="Ubuntu")
        with self.assertRaises(ValueError):
            OSFingerprint(target="192.0.2.1", status="unknown", confidence=0.5)

    def test_unknown_status_retains_evidence(self):
        evidence = (OSEvidence("banner", "OpenSSH 8.9"),)
        fp = OSFingerprint(target="192.0.2.1", status="unknown", evidence=evidence)
        self.assertEqual(fp.evidence, evidence)

    def test_identified_status_requires_candidate(self):
        evidence = (OSEvidence("ttl", "64"),)
        with self.assertRaises(ValueError):
            OSFingerprint(
                target="192.0.2.1",
                status="identified",
                confidence=0.9,
                evidence=evidence,
            )

    def test_identified_status_requires_evidence(self):
        with self.assertRaises(ValueError):
            OSFingerprint(
                target="192.0.2.1",
                status="identified",
                family="Linux",
                confidence=0.9,
                evidence=(),
            )

    def test_identified_status_validates_confidence_range(self):
        evidence = (OSEvidence("ttl", "64"),)
        for invalid_conf in (-0.1, 1.1, float("nan"), float("inf"), True, False, "0.9"):
            with self.subTest(conf=invalid_conf), self.assertRaises(ValueError):
                OSFingerprint(
                    target="192.0.2.1",
                    status="identified",
                    family="Linux",
                    confidence=invalid_conf,  # type: ignore[arg-type]
                    evidence=evidence,
                )

    def test_valid_identified_probable_possible_fingerprints(self):
        evidence = (
            OSEvidence("tcp_window", "65535"),
            OSEvidence("ttl", "64"),
        )
        for status in ("identified", "probable", "possible"):
            with self.subTest(status=status):
                fp = OSFingerprint(
                    target="192.0.2.1",
                    status=status,  # type: ignore[arg-type]
                    family="Linux",
                    name="Ubuntu 22.04",
                    confidence=0.85,
                    evidence=evidence,
                )
                self.assertEqual(fp.status, status)
                self.assertEqual(fp.family, "Linux")
                self.assertEqual(fp.name, "Ubuntu 22.04")
                self.assertEqual(fp.confidence, 0.85)
                self.assertEqual(fp.evidence, evidence)


if __name__ == "__main__":
    unittest.main()
