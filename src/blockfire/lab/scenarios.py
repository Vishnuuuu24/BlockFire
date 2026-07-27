"""Fail-closed catalogue lookup for bounded P2 scenarios.

This module resolves logical IDs into manifest-owned lab endpoints.  It never
accepts a shell fragment, address, tool flag, or external target from callers.
Actual generator processes are intentionally a separate, gated concern.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
from typing import Any

from contracts.validate import LABEL_PATH, SCENARIO_PATH, TOPOLOGY_PATH, ContractValidationError, validate_contracts


class ScenarioError(ValueError):
    """A request violates the frozen scenario allowlist or cap."""


@dataclass(frozen=True, slots=True)
class ScenarioRequest:
    scenario_id: str
    logical_target_id: str
    seed: int
    bounded_rate_pps: int
    bounded_duration_s: int
    demo_mode: bool = False


@dataclass(frozen=True, slots=True)
class ScenarioRunPlan:
    scenario_id: str
    scenario_version: str
    source_ids: tuple[str, ...]
    logical_target_id: str
    target_host_id: str
    target_ipv4: str
    protocol: str
    port: int
    emulation: str
    seed: int
    rate_pps: int
    duration_s: int
    max_events: int
    ground_truth: dict[str, Any]


class ScenarioCatalogue:
    def __init__(self, topology: dict[str, Any], catalogue: dict[str, Any], labels: dict[str, Any]) -> None:
        try:
            validate_contracts(topology, catalogue, labels)
        except ContractValidationError as exc:
            raise ScenarioError(str(exc)) from exc
        self._topology = topology
        self._catalogue = {item["id"]: item for item in catalogue["scenarios"]}
        self._services = {item["id"]: item for item in topology["services"]}
        self._hosts = {item["id"]: item for item in topology["hosts"]}

    @classmethod
    def load(
        cls,
        topology_path: Path = TOPOLOGY_PATH,
        scenario_path: Path = SCENARIO_PATH,
        label_path: Path = LABEL_PATH,
    ) -> "ScenarioCatalogue":
        def read(path: Path) -> dict[str, Any]:
            with path.open(encoding="utf-8") as source:
                return json.load(source)

        return cls(read(topology_path), read(scenario_path), read(label_path))

    def resolve(self, request: ScenarioRequest) -> ScenarioRunPlan:
        if not request.demo_mode:
            raise ScenarioError("scenario execution requires explicit demo mode")
        if request.seed < 0:
            raise ScenarioError("seed must be a non-negative integer")
        scenario = self._catalogue.get(request.scenario_id)
        if scenario is None:
            raise ScenarioError("scenario_id is not allowlisted")
        if request.logical_target_id not in scenario["logical_target_ids"]:
            raise ScenarioError("logical_target_id is not allowlisted for this scenario")
        bounds = scenario["bounds"]
        if not 0 < request.bounded_rate_pps <= bounds["max_rate_pps"]:
            raise ScenarioError("bounded_rate_pps exceeds the manifest cap")
        if not 0 < request.bounded_duration_s <= bounds["max_duration_s"]:
            raise ScenarioError("bounded_duration_s exceeds the manifest cap")
        max_possible_events = request.bounded_rate_pps * request.bounded_duration_s
        if max_possible_events > bounds["max_events"]:
            raise ScenarioError("rate and duration combination exceeds max_events")
        target = self._services[request.logical_target_id]
        target_host = self._hosts[target["host_id"]]
        return ScenarioRunPlan(
            scenario_id=scenario["id"],
            scenario_version=scenario["version"],
            source_ids=tuple(scenario["sources"]),
            logical_target_id=target["id"],
            target_host_id=target["host_id"],
            target_ipv4=target_host["ipv4"],
            protocol=target["protocol"],
            port=target["port"],
            emulation=scenario["emulation"],
            seed=request.seed,
            rate_pps=request.bounded_rate_pps,
            duration_s=request.bounded_duration_s,
            max_events=bounds["max_events"],
            ground_truth=dict(scenario["ground_truth"]),
        )
