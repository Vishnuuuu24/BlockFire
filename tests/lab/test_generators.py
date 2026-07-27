from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from blockfire.lab.generators import ScenarioGenerator
from blockfire.lab.safety import KillSwitch, OvsOwnedCleanup, OwnedObjectRegistry
from blockfire.lab.scenarios import ScenarioCatalogue, ScenarioRequest


class FakeProcess:
    pid = 4242


class FakeHost:
    def __init__(self) -> None:
        self.argv = None

    def popen(self, argv, **kwargs):
        self.argv = argv
        return FakeProcess()


class FakeNetwork:
    def __init__(self) -> None:
        self.hosts = {"att1": FakeHost()}

    def get(self, name):
        return self.hosts[name]


class GeneratorTests(unittest.TestCase):
    def test_generator_uses_fixed_python_argv_and_resolved_target_only(self) -> None:
        plan = ScenarioCatalogue.load().resolve(
            ScenarioRequest("S-DOS-BOUNDED", "dmz_web_http", 1, 1, 1, demo_mode=True)
        )
        with tempfile.TemporaryDirectory() as directory:
            registry = OwnedObjectRegistry(Path(directory) / "owned.json")
            kill_switch = KillSwitch(OvsOwnedCleanup(registry), Path(directory) / "decision-gate")
            network = FakeNetwork()
            running = ScenarioGenerator().start(network, plan, kill_switch)
        self.assertEqual(len(running), 1)
        self.assertEqual(network.hosts["att1"].argv[:3], ["python3", "-c", network.hosts["att1"].argv[2]])
        self.assertIn("10.77.10.11", network.hosts["att1"].argv[3])
        self.assertNotIn("shell=True", network.hosts["att1"].argv[2])


if __name__ == "__main__":
    unittest.main()
