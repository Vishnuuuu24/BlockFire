"""T-P0-004: frozen reference topology, safe scenarios, and label mapping."""

from __future__ import annotations

import unittest
from copy import deepcopy
from pathlib import Path

from contracts.validate import (
    ContractValidationError,
    LABEL_PATH,
    SCENARIO_PATH,
    TOPOLOGY_PATH,
    load_json,
    validate_contracts,
)


class ScenarioContractTests(unittest.TestCase):
    def test_reference_contract_is_valid(self) -> None:
        validate_contracts()

    def test_unbounded_or_incomplete_catalogue_is_rejected(self) -> None:
        fixture = Path(__file__).parent / "fixtures" / "invalid_scenario_unbounded.json"
        with self.assertRaises(ContractValidationError):
            validate_contracts(load_json(TOPOLOGY_PATH), load_json(fixture), load_json(LABEL_PATH))

    def test_public_address_control_is_rejected(self) -> None:
        unsafe_catalogue = deepcopy(load_json(SCENARIO_PATH))
        unsafe_catalogue["scenarios"][0]["public_address"] = "203.0.113.1"
        with self.assertRaises(ContractValidationError):
            validate_contracts(load_json(TOPOLOGY_PATH), unsafe_catalogue, load_json(LABEL_PATH))

    def test_reference_files_are_json_objects(self) -> None:
        for path in (TOPOLOGY_PATH, SCENARIO_PATH, LABEL_PATH):
            with self.subTest(path=path.name):
                self.assertIsInstance(load_json(path), dict)


if __name__ == "__main__":
    unittest.main()
