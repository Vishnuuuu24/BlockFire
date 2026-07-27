from __future__ import annotations

import unittest

from blockfire.lab.scenarios import ScenarioCatalogue, ScenarioError, ScenarioRequest
from blockfire.lab.topology import TopologyManifest


class TopologyAndScenarioTests(unittest.TestCase):
    def test_minimal_plan_is_role_complete_and_scale_is_exact(self) -> None:
        manifest = TopologyManifest.load()
        minimal = manifest.plan()
        scale = manifest.plan("scale_12_protected_3_external")
        self.assertEqual(len(minimal.hosts), 10)
        self.assertEqual(len(scale.hosts), 15)
        self.assertEqual(sum(host.zone != "EXT" for host in scale.hosts), 12)
        self.assertEqual(sum(host.zone == "EXT" for host in scale.hosts), 3)
        self.assertEqual(dict(minimal.router_core_ports), {"DMZ": 101, "CORP": 102, "OPS": 103, "EXT": 104})

    def test_only_allowlisted_bounded_scenario_request_resolves(self) -> None:
        catalogue = ScenarioCatalogue.load()
        plan = catalogue.resolve(
            ScenarioRequest("S-DOS-BOUNDED", "dmz_web_http", seed=7, bounded_rate_pps=100, bounded_duration_s=30, demo_mode=True)
        )
        self.assertEqual(plan.target_ipv4, "10.77.10.11")
        self.assertEqual(plan.port, 80)
        self.assertEqual(plan.max_events, 3000)

    def test_scenario_requires_demo_mode_and_combined_cap(self) -> None:
        catalogue = ScenarioCatalogue.load()
        with self.assertRaises(ScenarioError):
            catalogue.resolve(ScenarioRequest("S-DOS-BOUNDED", "dmz_web_http", 7, 100, 30, demo_mode=False))
        with self.assertRaises(ScenarioError):
            catalogue.resolve(ScenarioRequest("S-RECON-PORTSCAN", "dmz_web_http", 7, 10, 30, demo_mode=True))
        with self.assertRaises(ScenarioError):
            catalogue.resolve(ScenarioRequest("S-DOS-BOUNDED", "corp_database", 7, 1, 1, demo_mode=True))


if __name__ == "__main__":
    unittest.main()
