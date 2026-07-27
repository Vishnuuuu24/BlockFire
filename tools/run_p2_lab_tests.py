#!/usr/bin/env python3
"""Run P2 lab safety/topology unit tests without Mininet or OVS."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.discover(str(ROOT / "tests" / "lab"), pattern="test_*.py", top_level_dir=str(ROOT))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    print(f"P2 lab contract/safety verification: {'PASSED' if result.wasSuccessful() else 'FAILED'}")
    raise SystemExit(0 if result.wasSuccessful() else 1)
