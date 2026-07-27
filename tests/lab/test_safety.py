from __future__ import annotations

from pathlib import Path
import tempfile
import unittest
from uuid import UUID

from blockfire.lab.safety import (
    CommandResult,
    LabPreflight,
    LabSafetyError,
    OvsOwnedCleanup,
    OvsSnapshot,
    OwnedObjectRegistry,
    PreflightConfig,
)


class FakeRunner:
    def __init__(self) -> None:
        self.commands: list[tuple[str, ...]] = []

    def run(self, args, *, timeout_s=10.0):
        command = tuple(args)
        self.commands.append(command)
        if command[:2] == ("mn", "--version"):
            return CommandResult(command, 0, "2.3", "")
        if command[:2] == ("ovs-vsctl", "--version"):
            return CommandResult(command, 0, "ovs", "")
        if command[:2] == ("ovs-ofctl", "-O") and "show" in command:
            return CommandResult(command, 0, "OFPT", "")
        return CommandResult(command, 0, "", "")


class SafetyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.config = PreflightConfig("vboxnet0", ("10.77.10.0/24", "10.77.20.0/24"), "192.0.2.0/24", ("eth1",))

    def test_route_gate_rejects_default_on_vm_adapter(self) -> None:
        preflight = LabPreflight(self.config, FakeRunner())
        checks = preflight.check_vm_routes([
            {"dst": "default", "dev": "eth1"},
            {"dst": "192.0.2.0/24", "dev": "vboxnet0"},
        ])
        self.assertTrue(checks[0].passed)
        self.assertFalse(checks[1].passed)

    def test_router_route_gate_accepts_only_manifest_subnets(self) -> None:
        preflight = LabPreflight(self.config, FakeRunner())
        self.assertTrue(preflight.check_router_namespace_routes([{"dst": "10.77.10.0/24", "dev": "bf-router-eth0"}]).passed)
        self.assertFalse(preflight.check_router_namespace_routes([{"dst": "default", "dev": "bf-router-eth0"}]).passed)

    def test_cleanup_is_cookie_and_registry_scoped(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            registry = OwnedObjectRegistry(Path(directory) / "owned.json")
            registry.record_flow(5)
            registry.record_meter(0xBF000005)
            registry.record_group(0xBF000006)
            registry.record_mirror("bf-monitor")
            registry.record_port("bfmon0")
            runner = FakeRunner()
            commands = OvsOwnedCleanup(registry, runner).cleanup(dry_run=True)
        rendered = [" ".join(command) for command in commands]
        self.assertTrue(any("cookie=0xB10CF10000000000/0xFFFFFFFF00000000" in item for item in rendered))
        self.assertFalse(any("clear Bridge" in item for item in rendered))
        self.assertFalse(any("del-port sw-core foreign0" in item for item in rendered))

    def test_durable_registry_refuses_lower_cookie_uuid_collision(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            registry = OwnedObjectRegistry(Path(directory) / "owned.json")
            registry.record_action_uuid(UUID("00000000-0000-0000-0000-000000001234"))
            registry.persist()
            restored = OwnedObjectRegistry.load(registry.path)
            with self.assertRaises(LabSafetyError):
                restored.record_action_uuid(UUID("ffffffff-ffff-ffff-ffff-ffff00001234"))

    def test_foreign_snapshot_change_is_rejected(self) -> None:
        before = OvsSnapshot("cookie=0x0000000000000001 foreign", "meter=1", "group=1", "foreign0", "foreign-mirror")
        after = OvsSnapshot("cookie=0x0000000000000002 foreign", "meter=1", "group=1", "foreign0", "foreign-mirror")
        with tempfile.TemporaryDirectory() as directory:
            cleanup = OvsOwnedCleanup(OwnedObjectRegistry(Path(directory) / "owned.json"), FakeRunner())
            with self.assertRaises(LabSafetyError):
                cleanup.verify_foreign_survival(before, after)

    def test_cleanup_requires_owned_meter_to_be_gone_but_ignores_it_in_foreign_diff(self) -> None:
        before = OvsSnapshot("cookie=0xb10cf10000000001 owned", "meter:3204448257", "group_id=3204448258", "bfmon0", "bf-monitor")
        after = OvsSnapshot("", "meter:3204448257", "", "", "")
        with tempfile.TemporaryDirectory() as directory:
            cleanup = OvsOwnedCleanup(OwnedObjectRegistry(Path(directory) / "owned.json"), FakeRunner())
            with self.assertRaises(LabSafetyError):
                cleanup.verify_cleanup(before, after)

    def test_cleanup_accepts_nonempty_foreign_inventory_with_final_newlines(self) -> None:
        before = OvsSnapshot("cookie=0xb10cf10000000001 owned\nforeign-flow\n", "meter:3204448257\n", "", "bfmon0\nforeign0\n", "bf-monitor\n")
        after = OvsSnapshot("foreign-flow\n", "", "", "foreign0\n", "")
        with tempfile.TemporaryDirectory() as directory:
            cleanup = OvsOwnedCleanup(OwnedObjectRegistry(Path(directory) / "owned.json"), FakeRunner())
            cleanup.verify_cleanup(before, after)


if __name__ == "__main__":
    unittest.main()
