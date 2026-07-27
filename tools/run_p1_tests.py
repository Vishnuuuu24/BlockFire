#!/usr/bin/env python3
"""Run the replay-only P1 verification suites without installing the package."""

from __future__ import annotations

import argparse
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SOURCE_ROOT = ROOT / "src"
TEST_ROOT = ROOT / "tests"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--pattern", default="test_*.py")
    parser.add_argument("--label", default="P1 replay verification")
    args = parser.parse_args()
    sys.path.insert(0, str(SOURCE_ROOT))
    # P1 is a sealed replay evidence scope.  Later phase suites live under
    # ``tests/lab`` and ``tests/enforcement``; discovering the whole tree
    # would make their additions silently change the P1 evidence count.
    suite = unittest.TestSuite(
        unittest.defaultTestLoader.discover(str(TEST_ROOT / package), pattern=args.pattern, top_level_dir=str(ROOT))
        for package in ("audit", "contracts", "replay", "runtime")
    )
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    print(f"{args.label}: {'PASSED' if result.wasSuccessful() else 'FAILED'}")
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
