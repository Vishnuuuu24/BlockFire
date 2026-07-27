"""P1 strict producer/consumer fixtures and committed-schema regression."""

from __future__ import annotations

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from pydantic import ValidationError

from blockfire.audit import AuditVerifier, AuditWriter, VerificationState
from blockfire.contracts.evidence import ThreatVerdictV1
from blockfire.contracts.policy import EnforcementResultV1, EnforcementResultV2, PolicyDecisionV1


FIXTURES = Path(__file__).with_name("fixtures")
SCHEMAS = Path(__file__).parents[2] / "contracts" / "schemas"


def fixture(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


class P1RuntimeContractTests(unittest.TestCase):
    def test_valid_golden_runtime_records(self) -> None:
        self.assertEqual(ThreatVerdictV1.model_validate_json(fixture("threat_verdict_unavailable_valid.json")).evidence_state.value, "UNAVAILABLE")
        self.assertEqual(PolicyDecisionV1.model_validate_json(fixture("policy_decision_valid.json")).action.value, "BLOCK")
        self.assertEqual(EnforcementResultV1.model_validate_json(fixture("null_enforcement_valid.json")).backend.value, "NULL")

    def test_invalid_golden_runtime_records_fail_closed(self) -> None:
        for name, model in (
            ("threat_verdict_unavailable_score_invalid.json", ThreatVerdictV1),
            ("policy_decision_allow_ttl_invalid.json", PolicyDecisionV1),
            ("null_enforcement_ovs_claim_invalid.json", EnforcementResultV1),
        ):
            with self.subTest(name=name), self.assertRaises(ValidationError):
                model.model_validate_json(fixture(name))

    def test_generated_runtime_schemas_are_current(self) -> None:
        for model in (ThreatVerdictV1, PolicyDecisionV1, EnforcementResultV1):
            with self.subTest(model=model.__name__):
                self.assertEqual(
                    json.loads((SCHEMAS / f"{model.__name__}.schema.json").read_text(encoding="utf-8")),
                    model.model_json_schema(),
                )

    def test_live_v2_fixture_is_valid_and_v1_is_not_a_migration_target(self) -> None:
        live_payload = json.loads(fixture("ovs_enforcement_v2_valid.json"))
        live = EnforcementResultV2.model_validate_json(json.dumps(live_payload))
        self.assertEqual(live.backend.value, "OVS_OPENFLOW13")
        # V1 is frozen replay semantics; a V2 record cannot be silently
        # downcast or reinterpreted as a null-enforcement result.
        with self.assertRaises(ValidationError):
            EnforcementResultV1.model_validate_json(json.dumps(live_payload))
        with self.assertRaises(ValidationError):
            EnforcementResultV2.model_validate_json(fixture("null_enforcement_valid.json"))

    def test_invalid_live_state_combinations_fail_closed(self) -> None:
        for name in (
            "ovs_enforcement_v2_failed_probe_invalid.json",
            "ovs_enforcement_v2_revoked_missing_rollback_invalid.json",
            "ovs_enforcement_v2_missing_durations_invalid.json",
        ):
            with self.subTest(name=name), self.assertRaises(ValidationError):
                EnforcementResultV2.model_validate_json(fixture(name))

    def test_audit_writer_accepts_v2_as_a_typed_json_payload(self) -> None:
        live = EnforcementResultV2.model_validate_json(fixture("ovs_enforcement_v2_valid.json"))
        with TemporaryDirectory() as temporary:
            writer = AuditWriter("p2-lab", "v2-contract", Path(temporary) / "audit.jsonl")
            writer.append("ENFORCEMENT_RESULT", {"record": live.model_dump(mode="json")})
            self.assertEqual(AuditVerifier().verify(writer.events).state, VerificationState.VALID)

    def test_generated_v2_schema_is_current(self) -> None:
        self.assertEqual(
            json.loads((SCHEMAS / "EnforcementResultV2.schema.json").read_text(encoding="utf-8")),
            EnforcementResultV2.model_json_schema(),
        )


if __name__ == "__main__":
    unittest.main()
