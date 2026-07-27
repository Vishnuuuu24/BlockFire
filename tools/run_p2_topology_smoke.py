#!/usr/bin/env python3
"""T-NET-001 privileged smoke for the isolated manifest topology.

It validates only topology wiring, host-only routing, and the live preflight.
It deliberately installs no baseline or dynamic enforcement rules; action
effects are separate T-NET-002/003 procedures.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

from blockfire.lab.safety import LabPreflight, PreflightConfig  # noqa: E402
from blockfire.lab.topology import LabTopology, TopologyManifest  # noqa: E402


def _ping(source: object, target: str) -> tuple[bool, str]:
    result = source.cmd(f"ping -c 1 -W 1 {target}")
    return " 0% packet loss" in result, result


def main() -> int:
    if sys.platform != "linux" or os.geteuid() != 0:
        raise RuntimeError("T-NET-001 runs only as root inside the dedicated Linux VM")
    if os.environ.get("BLOCKFIRE_P2_LAB") != "1":
        raise RuntimeError("set BLOCKFIRE_P2_LAB=1 explicitly to arm T-NET-001")
    manifest = TopologyManifest.load()
    topology = LabTopology(manifest, "minimal")
    network = topology.start()
    try:
        preflight = LabPreflight(
            PreflightConfig(
                management_interface="enp0s5",
                management_cidr="10.37.129.0/24",
                lab_cidrs=manifest.lab_cidrs,
            )
        ).run(require_bridge=True)
        preflight.require_passed()
        router = network.get("bf-router")
        router_routes = json.loads(router.cmd("ip -j route"))
        router_check = LabPreflight(
            PreflightConfig("enp0s5", manifest.lab_cidrs, "10.37.129.0/24")
        ).check_router_namespace_routes(router_routes)
        if not router_check.passed:
            raise RuntimeError(router_check.detail)
        probe_results = {
            "ext1_to_web1": _ping(network.get("ext1"), "10.77.10.11"),
            "web1_to_db1": _ping(network.get("web1"), "10.77.20.21"),
            "wks1_to_scada1": _ping(network.get("wks1"), "10.77.30.21"),
        }
        probes = {name: result[0] for name, result in probe_results.items()}
        if not all(probes.values()):
            raise RuntimeError(
                f"topology reachability failed: {probes}; diagnostics={probe_results}; "
                f"router_addr={router.cmd('ip -j addr')}; router_routes={router.cmd('ip -j route')}"
            )
        print(json.dumps({"test": "T-NET-001", "state": "PASSED", "probes": probes, "preflight_hash": preflight.report_hash}))
        return 0
    except Exception as exc:
        print(json.dumps({"test": "T-NET-001", "state": "FAILED", "error": str(exc)}), file=sys.stderr)
        return 1
    finally:
        network.stop()


if __name__ == "__main__":
    raise SystemExit(main())
