#!/usr/bin/env python3
"""Run the CI-safe P1 golden PCAP vertical slice once."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from blockfire.runtime.golden import run_golden_replay  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fixture", type=Path, default=ROOT / "tests/replay/fixtures/golden_tcp_packets.pcap.base64")
    parser.add_argument("--output-root", type=Path, default=ROOT / "runs")
    parser.add_argument("--receiver-root", type=Path, default=ROOT / "runtime/host-checkpoint-receiver")
    parser.add_argument("--run-id")
    args = parser.parse_args()
    bundle, results = run_golden_replay(
        args.fixture, args.output_root, args.receiver_root, run_id=args.run_id, repository_root=ROOT
    )
    print(json.dumps({"run_directory": str(bundle.directory), **results}, sort_keys=True))
    return 0 if results["outcome"] == "PASSED" else 1


if __name__ == "__main__":
    raise SystemExit(main())
