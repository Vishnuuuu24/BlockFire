"""T-E2E-001: packet fixture to signed-checkpointed NullEnforcer result."""

from __future__ import annotations

import base64
from datetime import UTC, datetime, timedelta
import json
from pathlib import Path
import tempfile
import unittest
from uuid import uuid4

from blockfire.audit import AuditWriter, VerificationState
from blockfire.contracts.context import AssetContextV1, Criticality, Zone
from blockfire.contracts.flow import Protocol
from blockfire.flow import Packet, read_pcap_packets
from blockfire.runtime import (
    DeterministicAccessContextConfig,
    DeterministicAccessContextProvider,
    DeterministicSafetyPolicy,
    DeterministicThreatProvider,
    NullEnforcer,
    ReplayConfig,
    SeededDevice,
    SeededIdentity,
)
from blockfire.runtime.golden import run_golden_replay
from blockfire.runtime.orchestrator import ReplayOrchestrator, ReplayQueueSaturatedError


FIXTURE = Path(__file__).with_name("fixtures") / "golden_tcp_packets.pcap.base64"


class ReplayOrchestratorTests(unittest.TestCase):
    def _asset(self) -> AssetContextV1:
        return AssetContextV1(
            record_id=uuid4(), correlation_id=uuid4(), created_at_utc=datetime(2026, 7, 27, tzinfo=UTC),
            producer_version="test", asset_id="web", service_id="https", host_id="web-1", zone=Zone.DMZ,
            criticality=Criticality.HIGH, confidentiality_sensitivity=Criticality.HIGH,
            integrity_sensitivity=Criticality.HIGH, availability_sensitivity=Criticality.MODERATE,
            allowed_subject_classes=("external_client",), allowed_device_classes=("unmanaged_client",), registry_version="test",
        )

    def _orchestrator(self, audit_path: Path, max_queue_items: int = 32) -> ReplayOrchestrator:
        source, destination = "10.0.0.1", "10.0.0.2"
        context = DeterministicAccessContextProvider(
            DeterministicAccessContextConfig(
                identity_by_address={source: SeededIdentity("client", "external_client")},
                device_by_address={source: SeededDevice("device", "unmanaged_client")},
                zone_by_address={source: Zone.EXT, destination: Zone.DMZ},
            )
        )
        return ReplayOrchestrator(
            ReplayConfig(capture_id="orchestrator-test", max_queue_items=max_queue_items), self._asset(),
            DeterministicThreatProvider(), context, DeterministicSafetyPolicy(), NullEnforcer(),
            AuditWriter("test-node", "test-log", audit_path),
        )

    def test_golden_replay_preserves_correlation_and_audits_null_enforcement(self) -> None:
        packets = read_pcap_packets(base64.b64decode(FIXTURE.read_text().strip()))
        with tempfile.TemporaryDirectory() as temporary:
            result = self._orchestrator(Path(temporary) / "audit.jsonl").replay(packets)
        self.assertGreaterEqual(len(result.flow_records), 1)
        self.assertEqual(result.audit_state, VerificationState.VALID)
        self.assertEqual(result.audit_event_count, len(result.flow_records) * 6)
        self.assertEqual(result.queue_state.dropped_items, 0)
        self.assertTrue(all(item.correlation_id == result.flow_records[index].correlation_id for index, item in enumerate(result.decisions)))
        self.assertTrue(all(item.backend.value == "NULL" for item in result.enforcement_results))
        self.assertEqual(result.summary()["outcome"], "PASSED")

    def test_queue_saturation_fails_closed_without_silent_drop(self) -> None:
        base = datetime(2026, 7, 27, tzinfo=UTC)
        packets = (
            Packet(base, "10.0.0.1", "10.0.0.2", Protocol.UDP, 40, 50000, 443),
            Packet(base, "10.0.0.3", "10.0.0.2", Protocol.UDP, 40, 50001, 443),
        )
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaises(ReplayQueueSaturatedError):
                self._orchestrator(Path(temporary) / "audit.jsonl", max_queue_items=1).replay(packets)

    def test_one_command_bundle_contains_checkpoint_and_hashed_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            bundle, result = run_golden_replay(FIXTURE, root / "runs", root / "receiver", run_id="p1-e2e-test", repository_root=Path.cwd())
            manifest = json.loads((bundle.directory / "manifest.json").read_text())
            self.assertEqual(result["outcome"], "PASSED")
            self.assertEqual(result["checkpoint"]["verification_state"], "VALID")
            self.assertEqual(result["tamper_copy"]["verification_state"], "BROKEN_AT_N")
            self.assertFalse(result["tamper_copy"]["authoritative_audit_mutated"])
            self.assertTrue((bundle.directory / "artifacts" / "audit.jsonl").is_file())
            self.assertTrue((bundle.directory / "artifacts" / "signed_checkpoint.json").is_file())
            self.assertTrue(any(item["path"] == "results.json" for item in manifest["files"]))


if __name__ == "__main__":
    unittest.main()
