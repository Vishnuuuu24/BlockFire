"""T-UNIT-001 / P1-W02,W03 deterministic packet, flow, and feature math."""

from __future__ import annotations

import base64
from datetime import UTC, datetime, timedelta
import json
from pathlib import Path
import unittest

from blockfire.contracts.flow import Protocol
from blockfire.flow import FeatureExtractor, FlowAssembler, FlowAssemblerConfig, Packet, read_pcap_packets


FIXTURES = Path(__file__).with_name("fixtures")


class GoldenReplayFlowTests(unittest.TestCase):
    def setUp(self) -> None:
        self.packets = read_pcap_packets(base64.b64decode((FIXTURES / "golden_tcp_packets.pcap.base64").read_text().strip()))
        self.base = self.packets[0].captured_at_utc

    def test_pcap_fixture_decodes_to_expected_packet_envelope(self) -> None:
        self.assertEqual(len(self.packets), 5)
        self.assertEqual(self.packets[0].protocol, Protocol.TCP)
        self.assertEqual(self.packets[0].source_port, 50000)
        self.assertEqual(self.packets[2].ip_length_bytes, 100)

    def test_hand_computed_feature_expectations(self) -> None:
        assembler = FlowAssembler(FlowAssemblerConfig(capture_id="golden-pcap", scenario_id="P1-GOLDEN", t0_utc=self.base))
        for packet in self.packets:
            assembler.ingest(packet)
        snapshots = assembler.seal_until(self.base + timedelta(seconds=5))
        features = FeatureExtractor().extract(snapshots[-1])
        expected = json.loads((FIXTURES / "golden_tcp_expectations.json").read_text())["numeric"]
        actual = features.numeric.model_dump()
        self.assertEqual(tuple(actual), tuple(expected), "numeric feature order must remain exact V1 order")
        for name, value in expected.items():
            self.assertAlmostEqual(actual[name], value, places=12, msg=name)
        self.assertTrue(features.validity.idle_mean_valid)
        self.assertEqual(features.protocol, Protocol.TCP)
        self.assertEqual(features.service_port_bucket.value, "well_known")

    def test_half_open_window_excludes_packet_exactly_at_end(self) -> None:
        assembler = FlowAssembler(FlowAssemblerConfig(capture_id="boundary", t0_utc=self.base))
        for packet in self.packets[:2]:
            assembler.ingest(packet)
        assembler.ingest(Packet(self.base + timedelta(seconds=5), "10.0.0.1", "10.0.0.2", Protocol.TCP, 60, 50000, 443, 0x10, 4096, 99))
        first = assembler.seal_until(self.base + timedelta(seconds=5))[-1]
        self.assertEqual(first.record.forward.packet_count, 1)
        second = assembler.seal_until(self.base + timedelta(seconds=6))[-1]
        self.assertEqual(second.record.forward.packet_count, 1)
        self.assertEqual(second.record.last_packet_at_utc, self.base + timedelta(seconds=5))

    def test_tuple_reuse_after_termination_increments_instance_sequence(self) -> None:
        assembler = FlowAssembler(FlowAssemblerConfig(capture_id="reuse", t0_utc=self.base))
        for packet in self.packets:
            assembler.ingest(packet)
        assembler.ingest(Packet(self.base + timedelta(seconds=4, milliseconds=100), "10.0.0.1", "10.0.0.2", Protocol.TCP, 60, 50000, 443, 0x02, 4096, 10))
        snapshots = assembler.seal_until(self.base + timedelta(seconds=5))
        self.assertEqual(sorted({snapshot.record.flow_instance_seq for snapshot in snapshots}), [1, 2])

    def test_udp_is_direction_inferred_and_tcp_features_are_zero_invalid(self) -> None:
        assembler = FlowAssembler(FlowAssemblerConfig(capture_id="udp", t0_utc=self.base))
        assembler.ingest(Packet(self.base, "10.0.0.3", "10.0.0.4", Protocol.UDP, 48, 53000, 53))
        snapshot = assembler.seal_until(self.base + timedelta(seconds=1))[-1]
        features = FeatureExtractor().extract(snapshot)
        self.assertTrue(snapshot.record.validity.direction_inferred)
        self.assertEqual(features.numeric.syn_flag_count, 0)
        self.assertFalse(features.validity.init_win_valid)

    def test_midstream_tcp_and_icmp_preserve_direction_and_null_ports(self) -> None:
        midstream = FlowAssembler(FlowAssemblerConfig(capture_id="midstream", t0_utc=self.base))
        midstream.ingest(Packet(self.base, "10.0.0.8", "10.0.0.9", Protocol.TCP, 60, 44444, 80, 0x10, 1024))
        record = midstream.seal_until(self.base + timedelta(seconds=1))[-1].record
        self.assertTrue(record.validity.direction_inferred)
        self.assertEqual(record.capture_completeness.value, "UNKNOWN")
        icmp = FlowAssembler(FlowAssemblerConfig(capture_id="icmp", t0_utc=self.base))
        icmp.ingest(Packet(self.base, "10.0.0.8", "10.0.0.9", Protocol.ICMP, 48))
        icmp_record = icmp.seal_until(self.base + timedelta(seconds=1))[-1].record
        self.assertIsNone(icmp_record.originator_port)
        self.assertIsNone(icmp_record.responder_port)

    def test_observed_capture_drop_marks_snapshot_incomplete(self) -> None:
        assembler = FlowAssembler(FlowAssemblerConfig(capture_id="drop", t0_utc=self.base, capture_drop_observed=True))
        assembler.ingest(Packet(self.base, "10.0.0.3", "10.0.0.4", Protocol.UDP, 48, 53000, 53))
        record = assembler.seal_until(self.base + timedelta(seconds=1))[-1].record
        self.assertTrue(record.validity.capture_drop_observed)
        self.assertEqual(record.capture_completeness.value, "INCOMPLETE")


if __name__ == "__main__":
    unittest.main()
