"""T-CONTRACT-003: P0-W05 Zero Trust and resource-impact separation."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from pydantic import ValidationError

from blockfire.contracts.context import (
    AccessContextVerdictV1,
    AssetContextV1,
    ContextPolicyManifestV1,
)


FIXTURES = Path(__file__).with_name("fixtures")
SCHEMAS = Path(__file__).parents[2] / "contracts" / "schemas"


def fixture(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


class ContextContractGoldenFixtureTests(unittest.TestCase):
    def test_seeded_valid_context_and_asset_fixtures_are_separate(self) -> None:
        manifest = ContextPolicyManifestV1.model_validate_json(fixture("context_policy_manifest_valid.json"))
        context = AccessContextVerdictV1.model_validate_json(fixture("access_context_valid.json"))
        asset = AssetContextV1.model_validate_json(fixture("asset_context_valid.json"))

        self.assertEqual(context.context_policy_version, manifest.context_policy_version)
        self.assertEqual(context.reason_codes[-1].value, "CROSS_ZONE_ACCESS")
        self.assertEqual(asset.criticality.value, "CRITICAL")
        self.assertNotIn("criticality", AccessContextVerdictV1.model_fields)
        self.assertNotIn("access_context_risk", AssetContextV1.model_fields)

    def test_stale_and_missing_evidence_fixtures_preserve_required_reasons(self) -> None:
        stale = AccessContextVerdictV1.model_validate_json(fixture("access_context_stale_valid.json"))
        missing_zone = AccessContextVerdictV1.model_validate_json(fixture("access_context_missing_zone_valid.json"))

        self.assertIn("AUTH_STALE", {reason.value for reason in stale.reason_codes})
        self.assertIn("BEHAVIOR_UNAVAILABLE", {reason.value for reason in stale.reason_codes})
        self.assertEqual(missing_zone.network.risk_level.value, "HIGH")
        self.assertIn("DESTINATION_ZONE_UNKNOWN", {reason.value for reason in missing_zone.reason_codes})

    def test_asset_criticality_cannot_change_context_contract(self) -> None:
        context_payload = json.loads(fixture("access_context_valid.json"))
        asset_payload = json.loads(fixture("asset_context_valid.json"))
        original_context = AccessContextVerdictV1.model_validate_json(json.dumps(context_payload))
        asset_payload["criticality"] = "LOW"
        AssetContextV1.model_validate_json(json.dumps(asset_payload))
        self.assertEqual(AccessContextVerdictV1.model_validate_json(json.dumps(context_payload)), original_context)

    def test_invalid_fixtures_are_rejected(self) -> None:
        for name, model in (
            ("access_context_with_asset_criticality_invalid.json", AccessContextVerdictV1),
            ("access_context_stale_reason_missing_invalid.json", AccessContextVerdictV1),
            ("access_context_reason_order_invalid.json", AccessContextVerdictV1),
            ("access_context_missing_zone_not_high_invalid.json", AccessContextVerdictV1),
            ("asset_context_with_trust_invalid.json", AssetContextV1),
        ):
            with self.subTest(fixture=name), self.assertRaises(ValidationError):
                model.model_validate_json(fixture(name))

    def test_generated_json_schemas_are_current(self) -> None:
        for model in (ContextPolicyManifestV1, AccessContextVerdictV1, AssetContextV1):
            with self.subTest(model=model.__name__):
                generated = SCHEMAS / f"{model.__name__}.schema.json"
                self.assertTrue(generated.is_file(), f"run make contract-schema-export to create {generated}")
                self.assertEqual(json.loads(generated.read_text(encoding="utf-8")), model.model_json_schema())


if __name__ == "__main__":
    unittest.main()
