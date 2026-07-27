#!/usr/bin/env python3
"""Run one P0 contract suite only when its responsible work item adds it."""

from __future__ import annotations

import argparse
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
TEST_ROOT = ROOT / "tests" / "contracts"
SOURCE_ROOT = ROOT / "src"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--pattern", required=True)
    parser.add_argument("--label", required=True)
    args = parser.parse_args()

    # P0 intentionally has no package build configuration yet. Make the
    # contract-only source tree importable without installing project code.
    sys.path.insert(0, str(SOURCE_ROOT))

    matches = sorted(TEST_ROOT.glob(args.pattern)) if TEST_ROOT.is_dir() else []
    if not matches:
        print(f"{args.label}: NOT READY — no suite matching tests/contracts/{args.pattern}.")
        print("The target exists for P0-W10; its owning P0 work item must supply fixtures and tests.")
        return 2

    suite = unittest.defaultTestLoader.discover(str(TEST_ROOT), pattern=args.pattern, top_level_dir=str(ROOT))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
