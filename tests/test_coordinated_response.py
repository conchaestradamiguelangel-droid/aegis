"""Regression coverage for coordination alerts and independent containment."""

from types import SimpleNamespace
import unittest
from unittest.mock import patch

from layers import detector as module


class CoordinatedResponse(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.detector = module.AegisDetector()
        self.evidence = []
        self.actions = []
        self.detector.register_forensic_callback(self.evidence.append)
        self.detector.register_jump_callback(self.actions.append)
        self.detector.register_lockdown_callback(self.actions.append)
        self.clock = SimpleNamespace(now=100.0)
        self.enterContext(patch.object(module, "time", SimpleNamespace(monotonic=lambda: self.clock.now)))

    async def event(self, at, ip, path):
        self.clock.now = 100.0 + at
        await self.detector.register_network_event(ip=ip, port=8080, path=path)

    async def observe_overlap(self, source="192.0.2.1"):
        for at, ip in ((0, source), (0.2, "198.51.100.2"), (0.8, source), (1.0, "198.51.100.2")):
            await self.event(at, ip, "/health")

    async def test_shared_url_and_loopback_keep_forensic_evidence_without_containment(self):
        await self.observe_overlap(source="127.0.0.1")
        self.assertEqual(self.actions, [])
        self.assertEqual(len(self.evidence), 1)
        alert = self.evidence[0]
        self.assertEqual(alert.detection_type, module.DetectionType.COORDINATED)
        self.assertEqual(alert.confidence, module.ThreatConfidence.HIGH)
        self.assertEqual(alert.action_required, "ALERT")
        self.assertCountEqual(alert.evidence["active_ips"], ("127.0.0.1", "198.51.100.2"))
        self.assertEqual(set(alert.evidence["profiles"]), {"127.0.0.1", "198.51.100.2"})

    async def test_observation_neither_spams_alerts_nor_suppresses_independent_containment(self):
        await self.observe_overlap()
        await self.event(1.3, "198.51.100.2", "/fixture-one")
        await self.event(1.6, "198.51.100.2", "/fixture-two")
        self.assertEqual([e.detection_type.value for e in self.evidence], ["COORDINATED", "RECON_PATTERN"])
        self.assertEqual([e.action_required for e in self.actions], ["LOCKDOWN"])
        self.assertEqual(self.actions[0].confidence, module.ThreatConfidence.HIGH)

    async def test_confirmed_decoy_after_coordination_still_requests_jump(self):
        await self.observe_overlap()
        contact = SimpleNamespace(source_ip="198.51.100.2", source_port=8080, mine_name="fixture",
                                  mine_type=SimpleNamespace(value="fixture"), severity="test",
                                  method="fixture", contact_id="test", mine_id="test",
                                  fingerprint="test", payload=b"")
        await self.detector.on_mine_contact(contact)
        self.assertEqual([e.action_required for e in self.actions], ["JUMP"])
        self.assertEqual(self.actions[0].confidence, module.ThreatConfidence.CONFIRMED)
