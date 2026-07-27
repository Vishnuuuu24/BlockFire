from __future__ import annotations

import unittest

from blockfire.lab.live import install_baseline_pipeline
from blockfire.runtime.ovs_enforcement import CommandResult


class FakeRunner:
    def __init__(self) -> None:
        self.calls = []

    def run(self, args):
        self.calls.append(args)
        return CommandResult(args, 0)


class LiveHarnessTests(unittest.TestCase):
    def test_fixed_pipeline_uses_core_and_real_barrier_hook(self) -> None:
        runner = FakeRunner()
        install_baseline_pipeline(runner)
        self.assertEqual(len(runner.calls), 4)
        self.assertTrue(all(call[4] == "sw-core" for call in runner.calls))
        self.assertEqual(runner.calls[-1][-2:], ("barrier", "sw-core"))


if __name__ == "__main__":
    unittest.main()
