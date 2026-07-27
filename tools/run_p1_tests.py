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
    suite = unittest.defaultTestLoader.discover(str(TEST_ROOT), pattern=args.pattern, top_level_dir=str(ROOT))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    print(f"{args.label}: {'PASSED' if result.wasSuccessful() else 'FAILED'}")
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
