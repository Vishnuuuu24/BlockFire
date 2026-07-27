PYTHON ?= $(shell test -x .venv/bin/python && printf '.venv/bin/python' || printf 'python3')

.PHONY: contract-env contract-schema-export docs-check contract-test context-contract-test checkpoint-contract-test scenario-contract-test p0-control-smoke p1-test p2-lab-test p2-network-smoke

contract-env:
	python3 -m venv .venv
	.venv/bin/python -m pip install --upgrade pip
	.venv/bin/python -m pip install -r requirements-contracts.txt

contract-schema-export:
	$(PYTHON) tools/export_contract_schemas.py

docs-check:
	$(PYTHON) tools/docs_check.py

contract-test:
	$(PYTHON) tools/run_contract_tests.py --pattern test_schema_contract.py --label "P0-W04 / T-CONTRACT-002"

context-contract-test:
	$(PYTHON) tools/run_contract_tests.py --pattern test_context_contract.py --label "P0-W05 / T-CONTRACT-003"

checkpoint-contract-test:
	$(PYTHON) tools/run_contract_tests.py --pattern test_checkpoint_contract.py --label "P0-W07 / T-P0-003"

scenario-contract-test:
	$(PYTHON) tools/run_contract_tests.py --pattern test_scenario_contract.py --label "P0-W11 / T-P0-004"

p0-control-smoke:
	$(PYTHON) tools/p0_control_smoke.py

p1-test:
	$(PYTHON) tools/run_p1_tests.py --label "P1 replay verification"

p2-lab-test:
	$(PYTHON) tools/run_p2_lab_tests.py

p2-network-smoke:
	$(PYTHON) tools/run_p2_topology_smoke.py
