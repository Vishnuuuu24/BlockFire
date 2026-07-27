"""Stdlib validation for P0 contract-only topology and scenario manifests."""

from __future__ import annotations

import ipaddress
import json
from pathlib import Path
from typing import Any


class ContractValidationError(ValueError):
    """Raised when a P0 contract manifest violates its frozen safety boundary."""


ROOT = Path(__file__).resolve().parent
TOPOLOGY_PATH = ROOT / "topology" / "reference_topology.v1.json"
SCENARIO_PATH = ROOT / "scenarios" / "scenario_catalogue.v1.json"
LABEL_PATH = ROOT / "labels" / "label_mapping.v1.json"

EXPECTED_SCALE_HOSTS = {
    "web1", "web2", "dns1", "wks1", "wks2", "wks3", "wks4", "db1", "fileserv",
    "scada1", "iot1", "iot2", "att1", "att2", "ext1",
}
EXPECTED_SCENARIOS = {
    "S-BENIGN-MIXED", "S-RECON-PORTSCAN", "S-CREDENTIAL-FAIL", "S-DOS-BOUNDED",
    "S-EXFIL-SYNTHETIC", "S-C2-BEACON",
}
EXPECTED_TAXONOMY = {
    "benign": ("benign", True),
    "denial_of_service": ("denial of service", True),
    "reconnaissance_scan": ("reconnaissance/scan", True),
    "credential_attack": ("credential attack", True),
    "exfiltration": ("exfiltration", True),
    "command_and_control_like_beacon": ("command-and-control-like beacon", True),
    "unknown_anomaly": ("unknown anomaly", False),
    "ambiguous_unlabelled": ("ambiguous/unlabelled", False),
}
REQUIRED_MINIMAL_ROLES = {
    "public_web", "public_dns", "workstation_admin", "database", "file_service",
    "operations_controller", "operations_device", "benign_external_client", "simulated_attacker",
}
REQUIRED_MATRIX_IDS = [
    "management-safety", "ext-public-services", "ext-to-protected",
    "corp-workstations-approved-services", "web-to-database", "admin-to-ops-with-context",
    "ops-management-deny", "default-cross-zone-deny",
]
REQUIRED_EVENT_FIELDS = {
    "scenario_id", "event_id", "planned_start", "observed_end", "seed", "generator_exit_state",
}


def load_json(path: Path) -> dict[str, Any]:
    with path.open(encoding="utf-8") as manifest_file:
        return json.load(manifest_file)


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ContractValidationError(message)


def _ids(items: list[dict[str, Any]]) -> set[str]:
    return {item["id"] for item in items}


def validate_topology(topology: dict[str, Any]) -> None:
    _require(topology.get("contract_version") == "TopologyContractV1", "unexpected topology version")
    _require(topology.get("lab_scope") == "isolated_mininet_vm_only", "topology must be Mininet-lab-only")
    zones = topology.get("zones", {})
    _require(set(zones) == {"DMZ", "CORP", "OPS", "EXT"}, "topology must contain exactly DMZ/CORP/OPS/EXT")
    for zone_id, zone in zones.items():
        _require(zone.get("edge_switch_id"), f"{zone_id} requires an edge switch")
        ipaddress.ip_network(zone.get("cidr", ""), strict=True)

    hosts = topology.get("hosts", [])
    host_ids = _ids(hosts)
    _require(len(host_ids) == len(hosts), "host IDs must be unique")
    _require(host_ids == EXPECTED_SCALE_HOSTS, "scale profile host identities must match the reference topology")
    ips = set()
    macs = set()
    for host in hosts:
        host_ip = ipaddress.ip_address(host["ipv4"])
        _require(host["zone"] in zones, f"{host['id']} has an unknown zone")
        _require(host_ip in ipaddress.ip_network(zones[host["zone"]]["cidr"]), f"{host['id']} IP is outside its zone")
        _require(host["ipv4"] not in ips and host["mac"] not in macs, "host IPs and MACs must be unique")
        _require(host.get("edge_switch_id") == zones[host["zone"]]["edge_switch_id"], f"{host['id']} edge switch must match its zone")
        _require(isinstance(host.get("edge_ofport"), int) and host["edge_ofport"] > 0, f"{host['id']} requires a positive ofport")
        ips.add(host["ipv4"])
        macs.add(host["mac"])

    profiles = topology.get("profiles", {})
    minimal_ids = set(profiles.get("minimal", {}).get("host_ids", []))
    scale_ids = set(profiles.get("scale_12_protected_3_external", {}).get("host_ids", []))
    _require(minimal_ids <= host_ids, "minimal profile references unknown hosts")
    _require(scale_ids == EXPECTED_SCALE_HOSTS, "scale profile must be exactly 12 protected plus 3 external hosts")
    minimal_hosts = [host for host in hosts if host["id"] in minimal_ids]
    _require({host["zone"] for host in minimal_hosts} == set(zones), "minimal profile must retain every zone")
    _require(REQUIRED_MINIMAL_ROLES <= {host["role"] for host in minimal_hosts}, "minimal profile is not role-complete")
    _require(sum(host["zone"] != "EXT" for host in hosts) == 12, "scale profile requires 12 protected hosts")
    _require(sum(host["zone"] == "EXT" for host in hosts) == 3, "scale profile requires 3 external hosts")

    switches = topology.get("switches", [])
    switch_ids = _ids(switches)
    _require(len(switch_ids) == 5 and "sw-core" in switch_ids, "reference topology requires core plus four zone switches")
    _require(sum(bool(switch.get("enforcement_point")) for switch in switches) == 1, "exactly one inline enforcement point is required")
    _require(next(switch for switch in switches if switch["id"] == "sw-core").get("enforcement_point") is True, "core must be enforcement point")
    links = topology.get("links", [])
    _require(len(links) == 4, "core must have one link to every zone edge")
    _require({link["b"] for link in links} == {zone["edge_switch_id"] for zone in zones.values()}, "core links must cover all zone edges")

    services = topology.get("services", [])
    service_ids = _ids(services)
    _require(len(service_ids) == len(services), "service IDs must be unique")
    for service in services:
        _require(service["host_id"] in host_ids, f"service {service['id']} references unknown host")
        _require(service["protocol"] in {"tcp", "udp"} and 1 <= service["port"] <= 65535, f"service {service['id']} has unsafe protocol/port")

    matrix = topology.get("connectivity_matrix", [])
    _require([row.get("id") for row in matrix] == REQUIRED_MATRIX_IDS, "connectivity rows or precedence differ from frozen contract")
    _require([row.get("precedence") for row in matrix] == sorted(row.get("precedence") for row in matrix), "connectivity precedence must be ordered")
    _require(matrix[0].get("safety_protected") is True and matrix[0].get("baseline") == "ALLOW", "management safety allow must be first")
    _require(matrix[-1].get("baseline") == "DENY" and matrix[-1].get("services") == ["any"], "default cross-zone deny is required")
    for row in matrix:
        _require(row["baseline"] in {"ALLOW", "ALLOW_WITH_CONTEXT", "DENY"}, f"invalid baseline in {row['id']}")
        for selector_name in ("source", "destination"):
            selector = row[selector_name]
            _require(selector["kind"] in {"host", "zone", "role", "management_endpoint", "any"}, f"invalid {selector_name} selector")
            _require(bool(selector["ids"]), f"{row['id']} has an empty {selector_name} selector")
        for service_id in row["services"]:
            _require(service_id == "any" or service_id in service_ids or service_id == "control_api", f"matrix references unknown service {service_id}")

    management = topology.get("management_channel", {})
    _require(management.get("adapter_type") == "host_only", "management must use a host-only adapter")
    _require(management.get("bind_policy") == "loopback_or_host_only_allowlist", "management bind policy must be safe")
    _require(management.get("protected_from_policy_actions") is True, "management must be protected from policy actions")
    _require({endpoint["id"] for endpoint in management.get("endpoints", [])} == {"host-control", "vm-control"}, "management endpoint identities differ")


def validate_labels(labels: dict[str, Any]) -> None:
    _require(labels.get("contract_version") == "LabelMappingV1", "unexpected label mapping version")
    actual_taxonomy = {
        entry["id"]: (entry.get("display_name"), entry.get("supervised_eligible"))
        for entry in labels.get("taxonomy", [])
    }
    _require(actual_taxonomy == EXPECTED_TAXONOMY, "label taxonomy differs from the data contract")
    rules = labels.get("labeling_rules", {})
    _require(rules.get("matching_key") == "complete_available_flow_key_plus_time_and_event_id", "label matching key is not frozen")
    _require(rules.get("ambiguous_overlap_label") == "ambiguous_unlabelled", "ambiguous overlap must not be forced")
    _require(rules.get("unknown_anomaly_source") == "anomaly_system_outcome", "unknown anomaly cannot be a supervised scenario label")
    _require(rules.get("external_dataset_mapping_requires_review") is True, "external mappings require review")


def validate_scenarios(scenarios: dict[str, Any], topology: dict[str, Any], labels: dict[str, Any]) -> None:
    _require(scenarios.get("contract_version") == "ScenarioCatalogueV1", "unexpected scenario catalogue version")
    _require(scenarios.get("execution_scope") == "isolated_mininet_vm_only", "scenarios must be isolated-lab-only")
    policy = scenarios.get("generator_policy", {})
    _require(policy.get("allow_shell") is False, "scenario generator must not permit shell")
    _require(policy.get("requires_explicit_demo_mode") is True, "scenario execution requires demo mode")
    _require(policy.get("requires_kill_switch") is True and policy.get("requires_preflight") is True, "scenario safety gates are required")
    _require(set(policy.get("accepted_inputs", [])) == {"scenario_id", "logical_target_id", "seed", "bounded_rate_pps", "bounded_duration_s"}, "generator inputs must be bounded logical inputs only")
    _require(set(policy.get("forbidden_inputs", [])) == {"raw_address", "arbitrary_shell", "public_address", "unbounded_rate", "unbounded_duration"}, "unsafe generator inputs must be forbidden")

    host_ids = _ids(topology["hosts"])
    service_ids = _ids(topology["services"])
    taxonomy_ids = _ids(labels["taxonomy"])
    items = scenarios.get("scenarios", [])
    _require(_ids(items) == EXPECTED_SCENARIOS and len(items) == len(EXPECTED_SCENARIOS), "scenario catalogue must contain exactly the bounded reference scenarios")
    label_mapping = labels.get("scenario_label_mapping", {})
    _require(set(label_mapping) == EXPECTED_SCENARIOS, "every reference scenario requires a label mapping")
    for scenario in items:
        scenario_id = scenario["id"]
        _require(not ({"raw_address", "public_address", "target_address", "shell", "command"} & set(scenario)), f"{scenario_id} contains unsafe execution control")
        _require(scenario.get("label_id") == label_mapping.get(scenario_id), f"{scenario_id} label differs from mapping")
        _require(scenario.get("label_id") in taxonomy_ids, f"{scenario_id} label is not in taxonomy")
        _require(scenario.get("attack_family") == scenario.get("label_id"), f"{scenario_id} attack family must remain separate but aligned to its label")
        _require(set(scenario.get("sources", [])) <= host_ids and scenario.get("sources"), f"{scenario_id} references unknown source")
        _require(set(scenario.get("logical_target_ids", [])) <= service_ids and scenario.get("logical_target_ids"), f"{scenario_id} references unknown logical target")
        bounds = scenario.get("bounds", {})
        _require(0 < bounds.get("max_duration_s", 0) <= 120, f"{scenario_id} duration must be capped at 120 seconds")
        _require(0 < bounds.get("max_rate_pps", 0) <= 100, f"{scenario_id} rate must be capped at 100 pps")
        _require(0 < bounds.get("max_events", 0) <= 3000, f"{scenario_id} event count must be capped")
        if "max_payload_bytes" in bounds:
            _require(0 < bounds["max_payload_bytes"] <= 65536, f"{scenario_id} synthetic payload must be capped")
        ground_truth = scenario.get("ground_truth", {})
        _require(REQUIRED_EVENT_FIELDS <= set(ground_truth.get("required_fields", [])), f"{scenario_id} ground truth is not reproducible")
        _require("raw_address" not in json.dumps(scenario), f"{scenario_id} contains raw-address control")
    credential = next(item for item in items if item["id"] == "S-CREDENTIAL-FAIL")
    _require(credential["ground_truth"].get("real_credentials_permitted") is False, "credential scenario must use no real credentials")


def validate_contracts(
    topology: dict[str, Any] | None = None,
    scenarios: dict[str, Any] | None = None,
    labels: dict[str, Any] | None = None,
) -> None:
    topology = load_json(TOPOLOGY_PATH) if topology is None else topology
    scenarios = load_json(SCENARIO_PATH) if scenarios is None else scenarios
    labels = load_json(LABEL_PATH) if labels is None else labels
    validate_topology(topology)
    validate_labels(labels)
    validate_scenarios(scenarios, topology, labels)
