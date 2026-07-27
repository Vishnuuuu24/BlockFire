"""T-CONTRACT-002: P0-W04 golden contract validation."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from pydantic import ValidationError

from blockfire.contracts.flow import (
    FLOW_FEATURES_V1_SCHEMA_HASH,
    FlowFeaturesV1,
    FlowNumericFeaturesV1,
    FlowRecordV1,
)


FIXTURES = Path(__file__).with_name("fixtures")
SCHEMAS = Path(__file__).parents[2] / "contracts" / "schemas"


def fixture(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


class SchemaContractGoldenFixtureTests(unittest.TestCase):
    def test_flow_record_valid_fixture(self) -> None:
        record = FlowRecordV1.model_validate_json(fixture("flow_record_valid.json"))
        self.assertEqual(record.schema_name, "FlowRecordV1")
        self.assertEqual(record.protocol.value, "tcp")
        self.assertEqual(record.window_start_at_utc.isoformat(), "2026-07-27T00:00:00+00:00")

    def test_feature_valid_fixture_and_exact_order(self) -> None:
        features = FlowFeaturesV1.model_validate_json(fixture("flow_features_valid.json"))
        self.assertEqual(features.schema_hash, FLOW_FEATURES_V1_SCHEMA_HASH)
        self.assertEqual(
            FlowNumericFeaturesV1.ordered_feature_names(),
            (
                "flow_duration_s", "total_fwd_packets", "total_bwd_packets", "total_fwd_bytes", "total_bwd_bytes",
                "fwd_pkt_len_mean_bytes", "fwd_pkt_len_std_bytes", "fwd_pkt_len_max_bytes", "fwd_pkt_len_min_bytes",
                "bwd_pkt_len_mean_bytes", "bwd_pkt_len_std_bytes", "flow_bytes_per_s", "flow_packets_per_s",
                "flow_iat_mean_s", "flow_iat_std_s", "fwd_iat_mean_s", "fwd_iat_std_s", "bwd_iat_mean_s",
                "bwd_iat_std_s", "syn_flag_count", "fin_flag_count", "rst_flag_count", "psh_flag_count",
                "ack_flag_count", "urg_flag_count", "down_up_packet_ratio", "avg_pkt_size_bytes", "init_win_bytes_fwd",
                "active_mean_s", "idle_mean_s",
            ),
        )

    def test_invalid_golden_fixtures_are_rejected(self) -> None:
        for name, model in (
            ("flow_record_unknown_field_invalid.json", FlowRecordV1),
            ("flow_record_non_utc_invalid.json", FlowRecordV1),
            ("flow_features_schema_hash_invalid.json", FlowFeaturesV1),
            ("flow_features_placeholder_invalid.json", FlowFeaturesV1),
            ("flow_features_tcp_semantics_invalid.json", FlowFeaturesV1),
            ("flow_features_string_count_invalid.json", FlowFeaturesV1),
        ):
            with self.subTest(fixture=name), self.assertRaises(ValidationError):
                model.model_validate_json(fixture(name))

    def test_python_boundary_rejects_untyped_numeric_input(self) -> None:
        payload = json.loads(fixture("flow_features_valid.json"))
        payload["numeric"]["total_fwd_packets"] = "4"
        with self.assertRaises(ValidationError):
            FlowFeaturesV1.model_validate(payload)

    def test_generated_json_schemas_are_current(self) -> None:
        for model in (FlowRecordV1, FlowFeaturesV1):
            with self.subTest(model=model.__name__):
                generated = SCHEMAS / f"{model.__name__}.schema.json"
                self.assertTrue(generated.is_file(), f"run make contract-schema-export to create {generated}")
                self.assertEqual(json.loads(generated.read_text(encoding="utf-8")), model.model_json_schema())


if __name__ == "__main__":
    unittest.main()
