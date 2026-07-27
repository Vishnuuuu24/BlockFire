#!/usr/bin/env python3
"""Run P2-W06 OpenFlow adapter tests without requiring OVS or Mininet."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromName("tests.enforcement.test_ovs_enforcement")
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    print(f"P2 OpenFlow enforcement unit verification: {'PASSED' if result.wasSuccessful() else 'FAILED'}")
    raise SystemExit(0 if result.wasSuccessful() else 1)
