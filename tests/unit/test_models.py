"""Tests for shared data models (Asset, Relationship, Observation)."""

import unittest

from models.asset import Asset
from models.relationship import Relationship
from models.observation import Observation


class AssetTests(unittest.TestCase):
    def test_valid_asset_creation(self):
        asset = Asset(
            asset_id="host:192.0.2.1",
            address="192.0.2.1",
            hostname="lab.example",
            os_family="Linux/Unix",
            os_name="OpenSSH",
            os_confidence=0.5,
            tags=("host", "ssh"),
        )
        self.assertEqual(asset.asset_id, "host:192.0.2.1")
        self.assertEqual(asset.address, "192.0.2.1")
        self.assertEqual(asset.os_confidence, 0.5)

    def test_asset_rejects_empty_ids(self):
        with self.assertRaises(ValueError):
            Asset(asset_id="", address="192.0.2.1")
        with self.assertRaises(ValueError):
            Asset(asset_id="host:192.0.2.1", address="")

    def test_asset_rejects_invalid_confidence(self):
        with self.assertRaises(ValueError):
            Asset(asset_id="host:1", address="192.0.2.1", os_confidence=1.5)
        with self.assertRaises(ValueError):
            Asset(asset_id="host:1", address="192.0.2.1", os_confidence=True)


class RelationshipTests(unittest.TestCase):
    def test_valid_relationship_creation(self):
        rel = Relationship(
            relationship_id="rel:1",
            source_asset_id="host:192.0.2.1",
            target_asset_id="port:192.0.2.1:22",
            type="hosts-service",
            evidence="TCP/22 open",
            method="port-scan",
            confidence=0.8,
        )
        self.assertEqual(rel.type, "hosts-service")
        self.assertEqual(rel.confidence, 0.8)

    def test_relationship_rejects_invalid_type(self):
        with self.assertRaises(ValueError):
            Relationship(
                relationship_id="rel:1",
                source_asset_id="host:1",
                target_asset_id="host:2",
                type="invalid-type",
                evidence="x",
                method="y",
                confidence=0.5,
            )

    def test_relationship_rejects_invalid_confidence(self):
        with self.assertRaises(ValueError):
            Relationship(
                relationship_id="rel:1",
                source_asset_id="host:1",
                target_asset_id="host:2",
                type="hosts-service",
                evidence="x",
                method="y",
                confidence=-0.1,
            )


class ObservationTests(unittest.TestCase):
    def test_valid_observation_creation(self):
        obs = Observation(
            observation_id="obs:1",
            execution_id="exec:1",
            target="192.0.2.1",
            port=22,
            protocol="tcp",
            module="discovery",
            observation_type="port-state",
            state="open",
            evidence="TCP/22 open",
            confidence=0.9,
        )
        self.assertEqual(obs.target, "192.0.2.1")
        self.assertEqual(obs.port, 22)
        self.assertEqual(obs.confidence, 0.9)

    def test_observation_accepts_null_port(self):
        obs = Observation(
            observation_id="obs:1",
            execution_id="exec:1",
            target="192.0.2.1",
            port=None,
            protocol=None,
            module="discovery",
            observation_type="host-state",
            state="up",
            evidence="TCP/80 open",
        )
        self.assertIsNone(obs.port)

    def test_observation_rejects_invalid_port(self):
        with self.assertRaises(ValueError):
            Observation(
                observation_id="obs:1",
                execution_id="exec:1",
                target="192.0.2.1",
                port=0,
                protocol="tcp",
                module="discovery",
                observation_type="port-state",
                state="open",
                evidence="x",
            )


if __name__ == "__main__":
    unittest.main()
