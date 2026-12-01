"""Tests for topology graph and collector."""

import unittest
from unittest.mock import patch

from models.asset import Asset
from models.relationship import Relationship
from topology.graph import TopologyGraph, build_topology_from_scan_results
from topology.collector import (
    collect_from_discovery,
    collect_from_scan,
    collect_from_services,
    collect_from_os_fingerprint,
)
from discovery.result import ScanResult
from discovery.hosts import HostResult
from fingerprint.service import ServiceIdentification
from fingerprint.service import ServiceEvidence
from fingerprint.OS import OSFingerprint
from fingerprint.OS import OSEvidence


class TopologyGraphTests(unittest.TestCase):
    def test_add_and_get_asset(self):
        graph = TopologyGraph()
        asset = Asset(
            asset_id="host:192.0.2.1",
            address="192.0.2.1",
            os_family="Linux/Unix",
            os_name="OpenSSH",
            os_confidence=0.5,
        )
        graph.add_asset(asset)
        self.assertEqual(graph.asset_count(), 1)
        self.assertEqual(graph.get_asset("host:192.0.2.1"), asset)

    def test_add_relationship_and_neighbors(self):
        graph = TopologyGraph()
        graph.add_asset(Asset(asset_id="host:1", address="192.0.2.1"))
        graph.add_asset(Asset(asset_id="port:1:22", address="192.0.2.1:22"))
        graph.add_relationship(
            Relationship(
                relationship_id="rel:1",
                source_asset_id="host:1",
                target_asset_id="port:1:22",
                type="hosts-service",
                evidence="TCP/22 open",
                method="port-scan",
                confidence=0.8,
            )
        )
        self.assertEqual(graph.relationship_count(), 1)
        neighbors = graph.neighbors("host:1")
        self.assertIn("port:1:22", neighbors)

    def test_duplicate_relationship_updates_last_seen(self):
        graph = TopologyGraph()
        graph.add_asset(Asset(asset_id="host:1", address="192.0.2.1"))
        graph.add_asset(Asset(asset_id="port:1:22", address="192.0.2.1:22"))
        graph.add_relationship(
            Relationship(
                relationship_id="rel:1",
                source_asset_id="host:1",
                target_asset_id="port:1:22",
                type="hosts-service",
                evidence="TCP/22 open",
                method="port-scan",
                confidence=0.8,
            )
        )
        first_count = graph.relationship_count()
        graph.add_relationship(
            Relationship(
                relationship_id="rel:1",
                source_asset_id="host:1",
                target_asset_id="port:1:22",
                type="hosts-service",
                evidence="TCP/22 open",
                method="port-scan",
                confidence=0.8,
            )
        )
        self.assertEqual(graph.relationship_count(), first_count)

    def test_to_json_and_to_dict(self):
        graph = TopologyGraph()
        graph.add_asset(Asset(asset_id="host:1", address="192.0.2.1"))
        data = graph.to_dict()
        self.assertEqual(len(data["assets"]), 1)
        self.assertEqual(data["assets"][0]["address"], "192.0.2.1")
        json_text = graph.to_json()
        self.assertIn("192.0.2.1", json_text)

    def test_summary_includes_counts(self):
        graph = TopologyGraph()
        graph.add_asset(Asset(asset_id="host:1", address="192.0.2.1"))
        summary = graph.summary()
        self.assertIn("Ativos: 1", summary)
        self.assertIn("Relacionamentos: 0", summary)


class BuildTopologyTests(unittest.TestCase):
    def test_build_from_discovery_hosts(self):
        graph = TopologyGraph()
        results = [
            ("192.0.2.1", "up", 80, "TCP/80 open"),
            ("192.0.2.2", "unresponsive", None, "no signal"),
        ]
        build_topology_from_scan_results(
            graph,
            execution_id="exec:1",
            scan_results=[],
            host_results=results,
            service_results=[],
            os_results=[],
        )
        # 2 ativos hosts + 1 ativo porta (do host up); 1 relação discovery +
        # 1 relação scan (discovery também adiciona scan para portas up).
        self.assertEqual(graph.asset_count(), 3)
        self.assertEqual(graph.relationship_count(), 2)

    def test_build_from_scan_results(self):
        graph = TopologyGraph()
        results = [
            ("192.0.2.1", 22, "open", None, "TCP/22 open"),
            ("192.0.2.1", 80, "closed", "connection_reset", "TCP/80 closed (RST)"),
        ]
        build_topology_from_scan_results(
            graph,
            execution_id="exec:1",
            scan_results=results,
            host_results=[],
            service_results=[],
            os_results=[],
        )
        self.assertEqual(graph.asset_count(), 3)
        self.assertEqual(graph.relationship_count(), 2)


class CollectorTests(unittest.TestCase):
    def test_collect_from_discovery(self):
        graph = TopologyGraph()
        hosts = [
            (
                "192.0.2.1",
                HostResult("192.0.2.1", "up", 80, "TCP/80 open"),
            ),
        ]
        graph = collect_from_discovery(graph, hosts)
        self.assertEqual(graph.asset_count(), 2)
        # 1 relação discovery + 1 relação scan (discovery adiciona scan para
        # porta up).
        self.assertEqual(graph.relationship_count(), 2)

    def test_collect_from_scan(self):
        graph = TopologyGraph()
        results = [
            ("192.0.2.1", 22, ScanResult("192.0.2.1", 22, "tcp", "open")),
            (
                "192.0.2.1",
                80,
                ScanResult("192.0.2.1", 80, "tcp", "closed", reason="connection_reset"),
            ),
        ]
        graph = collect_from_scan(graph, results)
        self.assertEqual(graph.asset_count(), 3)
        # 2 relações scan + 2 relações discovery (scan também adiciona host
        # up para cada resultado).
        self.assertEqual(graph.relationship_count(), 4)

    def test_collect_from_services(self):
        graph = TopologyGraph()
        identifications = [
            (
                "192.0.2.1",
                22,
                ServiceIdentification(
                    "192.0.2.1", 22, "tcp", "identified", "ssh", "high",
                    evidence=(ServiceEvidence("banner", "SSH-2.0-OpenSSH"),),
                ),
            ),
        ]
        graph = collect_from_services(graph, identifications)
        self.assertEqual(graph.asset_count(), 2)
        # 1 relação service + 1 relação discovery (services adiciona host up).
        self.assertEqual(graph.relationship_count(), 2)

    def test_collect_from_os_fingerprint(self):
        graph = TopologyGraph()
        assessments = [
            (
                "192.0.2.1",
                OSFingerprint(
                    "192.0.2.1", "probable", "Linux/Unix", "OpenSSH", 0.5,
                    evidence=(OSEvidence("banner", "SSH-2.0-OpenSSH"),),
                ),
            ),
        ]
        graph = collect_from_os_fingerprint(graph, assessments)
        self.assertEqual(graph.asset_count(), 1)
        # assets: 1 host; relationships: 1 shares-os (to os:Linux/Unix)
        self.assertEqual(graph.relationship_count(), 1)

    def test_collect_all_combines_collections(self):
        graph = TopologyGraph()
        hosts = [("192.0.2.1", HostResult("192.0.2.1", "up", 80, "TCP/80 open"))]
        graph = collect_from_discovery(graph, hosts)
        scan_results = [
            ("192.0.2.1", 22, ScanResult("192.0.2.1", 22, "tcp", "open"))
        ]
        graph = collect_from_scan(graph, scan_results)
        self.assertEqual(graph.asset_count(), 3)
        # discovery: 2 relações (discovery + scan para porta 80).
        # scan: 2 relações (scan + discovery para porta 22).
        self.assertEqual(graph.relationship_count(), 4)


if __name__ == "__main__":
    unittest.main()
