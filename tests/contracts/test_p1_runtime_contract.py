"""P1 strict producer/consumer fixtures and committed-schema regression."""

from __future__ import annotations

import json
from pathlib import Path
import unittest

from pydantic import ValidationError

from blockfire.contracts.evidence import ThreatVerdictV1
from blockfire.contracts.policy import EnforcementResultV1, PolicyDecisionV1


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


if __name__ == "__main__":
    unittest.main()
