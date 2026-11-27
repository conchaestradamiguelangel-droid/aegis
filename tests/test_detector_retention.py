from datetime import datetime, timezone
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from layers import detector as module


def event(kind=module.DetectionType.COORDINATED, action="ALERT", origins=None, evidence=None):
    return module.DetectionEvent("fixture", datetime.now(timezone.utc), kind,
                                 module.ThreatConfidence.HIGH, origins or ["192.0.2.1"], [],
                                 evidence or {}, action, 0.0)


class DetectorRetentionTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.clock = SimpleNamespace(now=100.0)
        self.enterContext(patch.object(module, "time", SimpleNamespace(monotonic=lambda: self.clock.now)))

    async def test_sampled_history_is_bounded_and_counters_never_roll_over(self):
        detector = module.AegisDetector()
        forensic = Mock()
        detector.register_forensic_callback(forensic)
        origins = [f"192.0.2.{n}" for n in range(1, 31)]
        payload = {"profiles": {ip: {"paths": ["x" * 1000] * 15} for ip in origins}}
        current = event(origins=origins, evidence=payload)
        for i in range(320):
            self.clock.now += detector._DEDUP_WINDOW + 1
            await detector._active._emit(current)
        self.assertEqual(detector.total_detections(), 320)
        self.assertEqual(detector._active.total_detections(), 320)
        self.assertIs(forensic.call_args.args[0], current)
        self.assertEqual(forensic.call_args.args[0].evidence, payload)
        self.assertEqual(len(detector.get_detection_log()), module._HISTORY_LIMIT)
        self.assertLess(len(detector.get_detection_log()[-1]["source_ips"]), len(origins))
        self.clock.now += module._HISTORY_TTL_S
        self.assertEqual(detector.get_detection_log(), [])
        self.assertEqual(detector.total_detections(), 320)

    async def test_lifetime_port_evidence_still_requests_containment_after_long_gaps(self):
        detector = module.AegisDetector()
        requests = Mock()
        detector.register_lockdown_callback(requests)
        ip = "192.0.2.1"
        for port in (8001, 8002, 8003):
            self.clock.now += 1800
            await detector.register_network_event(ip, port, "/fixture")
        requests.assert_called_once()
        detection = requests.call_args.args[0]
        self.assertEqual((detection.detection_type.value, detection.action_required), ("EXPLORATION", "LOCKDOWN"))
        self.assertEqual(detection.evidence["ports_touched"], [8001, 8002, 8003])

    async def test_profile_evidence_saturates_without_evicting_earlier_witnesses(self):
        agent = module.ActiveAgent(None)
        profile = agent._get_profile("192.0.2.1")
        for i in range(1, 1001):
            profile.add_event("fixture", f"/fixture/{i}", 8000 + i)
        self.assertEqual((profile.unique_paths(), profile.unique_ports()), (32, 32))
        self.assertEqual(profile.total_events, 1000)
        self.assertEqual(len(profile.request_times), 500)
        self.assertIn("/fixture/1", profile.paths_touched)
        self.assertIn(8001, profile.ports_touched)

    async def test_dedup_expires_without_suppressing_a_new_defensive_event_under_pressure(self):
        detector = module.AegisDetector()
        requests = Mock()
        detector.register_lockdown_callback(requests)
        first = ["192.0.2.1"]
        second = ["192.0.2.2"]
        with patch.object(module, "_DEDUP_LIMIT", 1):
            await detector._handle_detection(event(action="LOCKDOWN", origins=first))
            await detector._handle_detection(event(action="LOCKDOWN", origins=first))
            await detector._handle_detection(event(action="LOCKDOWN", origins=second))
        self.assertEqual(requests.call_count, 2)
        self.assertEqual(len(detector._recent_detection_ips), 1)
        self.assertEqual(detector.status()["dedup_overflow"], 1)
        self.clock.now += detector._DEDUP_WINDOW
        await detector._handle_detection(event(action="LOCKDOWN", origins=second))
        self.assertEqual(requests.call_count, 3)
        self.assertEqual({key[0] for key in detector._recent_detection_ips}, set(second))

    async def test_passive_contacts_expire_but_confirmed_payload_and_total_are_preserved(self):
        detector = module.AegisDetector()
        jump = Mock()
        detector.register_jump_callback(jump)
        ip = "192.0.2.1"
        contact = SimpleNamespace(source_ip=ip, source_port=0, mine_name="fixture", severity=1,
                                  mine_type=SimpleNamespace(value="fixture"), method="fixture",
                                  contact_id="fixture", mine_id="fixture", fingerprint="fixture", payload=b"x" * 256)
        for i in range(300):
            self.clock.now += 1
            await detector.on_mine_contact(contact)
        self.assertEqual(jump.call_count, 300)
        self.assertEqual(jump.call_args.args[0].evidence["payload_hex"], contact.payload.hex())
        self.assertEqual(detector._passive.total_contacts(), 300)
        self.assertEqual(len(detector._passive.contacts_from_ip(ip)), module._HISTORY_LIMIT)
        self.clock.now += module._HISTORY_TTL_S
        self.assertEqual(detector._passive.contacts_from_ip(ip), [])
        self.assertEqual(detector._passive.total_contacts(), 300)
