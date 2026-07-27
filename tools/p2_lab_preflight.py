#!/usr/bin/env python3
"""Run the fail-closed P2 Linux-lab environment/live preflight.

This command does not create a topology, change OVS, or start a generator.
Run ``environment`` before starting Mininet and ``live`` only after the
manifest topology exists, then archive its JSON report in the run bundle.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

from blockfire.lab.safety import LabPreflight, PreflightConfig  # noqa: E402
from blockfire.lab.topology import TopologyManifest  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("stage", choices=("environment", "live"))
    parser.add_argument("--management-interface", required=True)
    parser.add_argument("--management-cidr", required=True)
    parser.add_argument("--scenario-interface", action="append", default=[])
    parser.add_argument("--bridge", default="sw-core")
    args = parser.parse_args()

    manifest = TopologyManifest.load()
    config = PreflightConfig(
        management_interface=args.management_interface,
        management_cidr=args.management_cidr,
        scenario_interfaces=tuple(args.scenario_interface),
        lab_cidrs=manifest.lab_cidrs,
        bridge=args.bridge,
    )
    report = LabPreflight(config).run(require_bridge=args.stage == "live")
    print(json.dumps({"stage": args.stage, "passed": report.passed, "report_hash": report.report_hash,
                      "checks": [{"id": item.check_id, "passed": item.passed, "detail": item.detail} for item in report.checks]}, indent=2))
    return 0 if report.passed else 2


if __name__ == "__main__":
    raise SystemExit(main())
