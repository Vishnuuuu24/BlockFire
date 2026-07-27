"""P2 lab preflight, owned-object cleanup, and kill-switch controls.

All subprocess calls use fixed argument vectors.  A failed check is a failed
gate: callers must not arm a scenario after a partial preflight report.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import re
import signal
import subprocess
from typing import Callable, Protocol, Sequence
from uuid import UUID


COOKIE_PREFIX = "0xB10CF10000000000"
COOKIE_MASK = "0xFFFFFFFF00000000"
OPENFLOW_VERSION = "OpenFlow13"
# The accepted P0 topology contract owns this identity.  ADR-006's earlier
# ``s_core`` spelling was a proposal; silently targeting it would cause the
# P2 adapter to mutate an unrelated bridge or fail closed on the live VM.
CORE_BRIDGE = "sw-core"
PROJECT_MIRROR_NAMES = ("bf-monitor",)
PROJECT_PORT_NAMES = ("bfmon0", "bfquar0")
PROJECT_METER_MIN = 0xBF000000
PROJECT_METER_MAX = 0xBFFFFFFF
PROJECT_GROUP_MIN = 0xBF000000
PROJECT_GROUP_MAX = 0xBFFFFFFF


class LabSafetyError(RuntimeError):
    """The isolated-lab safety contract was not met."""


@dataclass(frozen=True, slots=True)
class CommandResult:
    args: tuple[str, ...]
    returncode: int
    stdout: str
    stderr: str


class CommandRunner(Protocol):
    def run(self, args: Sequence[str], *, timeout_s: float = 10.0) -> CommandResult: ...


class OvsOwnershipSink(Protocol):
    """Narrow crash-recovery hook for the P2 OVS adapter.

    The enforcer records ownership *before* its first mutable OVS operation;
    the kill switch can then clean a process-crash partial apply without any
    bridge-wide deletion or inference from untrusted OVS text.
    """

    def record_action_uuid(self, action_id: UUID) -> None: ...

    def record_meter(self, meter_id: int) -> None: ...

    def persist(self) -> None: ...


class SubprocessRunner:
    """No-shell runner used only by the privileged Linux-lab entry points."""

    def run(self, args: Sequence[str], *, timeout_s: float = 10.0) -> CommandResult:
        completed = subprocess.run(
            list(args), check=False, shell=False, text=True, capture_output=True, timeout=timeout_s
        )
        return CommandResult(tuple(args), completed.returncode, completed.stdout, completed.stderr)


@dataclass(frozen=True, slots=True)
class PreflightCheck:
    check_id: str
    passed: bool
    detail: str


@dataclass(frozen=True, slots=True)
class PreflightReport:
    checks: tuple[PreflightCheck, ...]

    @property
    def passed(self) -> bool:
        return all(check.passed for check in self.checks)

    @property
    def report_hash(self) -> str:
        payload = [asdict(check) for check in self.checks]
        return sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

    def require_passed(self) -> None:
        if not self.passed:
            failed = ", ".join(check.check_id for check in self.checks if not check.passed)
            raise LabSafetyError(f"preflight failed: {failed}")


@dataclass(frozen=True, slots=True)
class PreflightConfig:
    """VM-specific values supplied by the operator, never scenario callers."""

    management_interface: str
    lab_cidrs: tuple[str, ...]
    management_cidr: str
    scenario_interfaces: tuple[str, ...] = ()
    bridge: str = CORE_BRIDGE

    def __post_init__(self) -> None:
        if not self.management_interface:
            raise LabSafetyError("the host-only management interface identity is required")
        if self.management_interface in self.scenario_interfaces:
            raise LabSafetyError("management interface cannot be scenario-facing")
        if not self.lab_cidrs:
            raise LabSafetyError("at least one manifest lab CIDR is required")


def _is_lab_route(route: dict[str, object], lab_cidrs: tuple[str, ...]) -> bool:
    destination = str(route.get("dst", "default"))
    # Any default route from an attacker namespace can reach unknown external
    # targets, even if the VM itself happens to have restricted DNS.
    if destination == "default":
        return False
    return destination in lab_cidrs


class LabPreflight:
    """Route and tool checks required before enforcement/scenario arming."""

    def __init__(self, config: PreflightConfig, runner: CommandRunner | None = None) -> None:
        self.config = config
        self.runner = runner or SubprocessRunner()

    def _run(self, args: Sequence[str]) -> CommandResult:
        result = self.runner.run(args)
        if result.returncode != 0:
            return result
        return result

    def check_host(self, *, require_bridge: bool = True) -> tuple[PreflightCheck, ...]:
        checks: list[PreflightCheck] = [
            PreflightCheck("linux-vm", platform.system() == "Linux", f"platform={platform.system()}"),
        ]
        checks_to_run: list[tuple[str, tuple[str, ...]]] = [
            ("mininet-installed", ("mn", "--version")),
            ("ovs-installed", ("ovs-vsctl", "--version")),
        ]
        if require_bridge:
            checks_to_run.append(("openflow13-core-visible", ("ovs-ofctl", "-O", OPENFLOW_VERSION, "show", self.config.bridge)))
        for check_id, args in checks_to_run:
            result = self._run(args)
            checks.append(PreflightCheck(check_id, result.returncode == 0, result.stderr.strip() or result.stdout.strip()))
        return tuple(checks)

    def check_vm_routes(self, route_payload: list[dict[str, object]] | None = None) -> tuple[PreflightCheck, ...]:
        if route_payload is None:
            result = self._run(("ip", "-j", "route"))
            if result.returncode != 0:
                return (PreflightCheck("vm-route-query", False, result.stderr.strip()),)
            try:
                route_payload = json.loads(result.stdout)
            except json.JSONDecodeError:
                return (PreflightCheck("vm-route-query", False, "ip route output was not JSON"),)
        management_routes = [route for route in route_payload if str(route.get("dev", "")) == self.config.management_interface]
        non_management_routes = [route for route in route_payload if str(route.get("dev", "")) != self.config.management_interface]
        unsafe_management = [route for route in management_routes if str(route.get("dst", "")) not in {self.config.management_cidr}]
        unsafe_other = [route for route in non_management_routes if not _is_lab_route(route, self.config.lab_cidrs)]
        return (
            PreflightCheck(
                "host-only-management-route-only",
                not unsafe_management,
                "management adapter has only its allowlisted subnet" if not unsafe_management else json.dumps(unsafe_management, sort_keys=True),
            ),
            PreflightCheck(
                "vm-no-external-or-default-route",
                not unsafe_other,
                "non-management routes are lab-only" if not unsafe_other else json.dumps(unsafe_other, sort_keys=True),
            ),
            PreflightCheck(
                "management-interface-present",
                any(str(route.get("dev", "")) == self.config.management_interface for route in route_payload),
                f"management_interface={self.config.management_interface}",
            ),
        )

    def check_router_namespace_routes(self, route_payload: list[dict[str, object]]) -> PreflightCheck:
        """The multi-homed in-lab router must not have any non-lab/default route.

        Attacker hosts legitimately use an in-lab default gateway to reach the
        other three lab zones.  The router is the egress boundary, so rejecting
        that host default route would make the required topology impossible
        without improving isolation.
        """
        unsafe = [route for route in route_payload if not _is_lab_route(route, self.config.lab_cidrs)]
        return PreflightCheck(
            "lab-router-no-external-or-default-route",
            not unsafe,
            "lab-only routes" if not unsafe else json.dumps(unsafe, sort_keys=True),
        )

    def run(
        self, *, route_payload: list[dict[str, object]] | None = None, require_bridge: bool = True
    ) -> PreflightReport:
        return PreflightReport(self.check_host(require_bridge=require_bridge) + self.check_vm_routes(route_payload))


@dataclass(slots=True)
class OwnedObjectRegistry:
    """Append-only per-run record of objects BlockFire is allowed to remove."""

    path: Path
    flow_action_ids: set[int] = field(default_factory=set)
    flow_action_owners: dict[int, str] = field(default_factory=dict)
    meter_ids: set[int] = field(default_factory=set)
    group_ids: set[int] = field(default_factory=set)
    mirror_names: set[str] = field(default_factory=set)
    port_names: set[str] = field(default_factory=set)

    @classmethod
    def load(cls, path: Path) -> "OwnedObjectRegistry":
        if not path.exists():
            return cls(path)
        payload = json.loads(path.read_text(encoding="utf-8"))
        return cls(
            path=path,
            flow_action_ids=set(payload.get("flow_action_ids", [])),
            flow_action_owners={int(key): value for key, value in payload.get("flow_action_owners", {}).items()},
            meter_ids=set(payload.get("meter_ids", [])),
            group_ids=set(payload.get("group_ids", [])),
            mirror_names=set(payload.get("mirror_names", [])),
            port_names=set(payload.get("port_names", [])),
        )

    def record_flow(self, action_id: int) -> None:
        if not 0 <= action_id <= 0xFFFFFFFF:
            raise LabSafetyError("action id must fit the BlockFire cookie lower 32 bits")
        self.flow_action_ids.add(action_id)

    def record_action_uuid(self, action_id: UUID) -> None:
        lower_32 = action_id.int & 0xFFFFFFFF
        existing = self.flow_action_owners.get(lower_32)
        if existing is not None and existing != str(action_id):
            raise LabSafetyError("action UUID collides with a previously registered BlockFire cookie lower 32 bits")
        self.record_flow(lower_32)
        self.flow_action_owners[lower_32] = str(action_id)

    def record_meter(self, meter_id: int) -> None:
        if not PROJECT_METER_MIN <= meter_id <= PROJECT_METER_MAX:
            raise LabSafetyError("meter id is outside the BlockFire namespace")
        self.meter_ids.add(meter_id)

    def record_group(self, group_id: int) -> None:
        if not PROJECT_GROUP_MIN <= group_id <= PROJECT_GROUP_MAX:
            raise LabSafetyError("group id is outside the BlockFire namespace")
        self.group_ids.add(group_id)

    def record_mirror(self, name: str) -> None:
        if name not in PROJECT_MIRROR_NAMES:
            raise LabSafetyError("mirror name is not BlockFire-owned")
        self.mirror_names.add(name)

    def record_port(self, name: str) -> None:
        if name not in PROJECT_PORT_NAMES:
            raise LabSafetyError("port name is not BlockFire-owned")
        self.port_names.add(name)

    def persist(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "flow_action_ids": sorted(self.flow_action_ids),
            "flow_action_owners": {str(key): self.flow_action_owners[key] for key in sorted(self.flow_action_owners)},
            "meter_ids": sorted(self.meter_ids),
            "group_ids": sorted(self.group_ids),
            "mirror_names": sorted(self.mirror_names),
            "port_names": sorted(self.port_names),
        }
        temporary = self.path.with_suffix(".tmp")
        temporary.write_text(json.dumps(payload, sort_keys=True, indent=2) + "\n", encoding="utf-8")
        os.replace(temporary, self.path)


@dataclass(frozen=True, slots=True)
class OvsSnapshot:
    flows: str
    meters: str
    groups: str
    ports: str
    mirrors: str

    @property
    def foreign_fingerprint(self) -> str:
        """Stable comparison excluding only exactly owned namespaces."""
        content = "\n".join(
            (
                _strip_owned_flows(self.flows),
                _strip_owned_numeric(self.meters),
                _strip_owned_numeric(self.groups),
                _strip_owned_names(self.ports, PROJECT_PORT_NAMES),
                _strip_owned_names(self.mirrors, PROJECT_MIRROR_NAMES),
            )
        )
        return sha256(content.encode()).hexdigest()


def _strip_owned_flows(value: str) -> str:
    marker = "cookie=0xb10cf1"
    return "".join(line for line in value.splitlines(keepends=True) if marker not in line.lower())


def _strip_owned_numeric(value: str) -> str:
    def belongs(line: str) -> bool:
        # ovs-ofctl renders these differently across supported OVS releases:
        # ``meter=...``, ``meter:...``, and ``group_id=...`` are all seen.
        match = re.search(r"(?:meter(?:_id)?|group(?:_id)?)[=: ]\s*(0x[0-9a-fA-F]+|\d+)", line)
        if match is None:
            return False
        return PROJECT_METER_MIN <= int(match.group(1), 0) <= PROJECT_METER_MAX

    return "".join(line for line in value.splitlines(keepends=True) if not belongs(line))


def _strip_owned_names(value: str, owned_names: tuple[str, ...]) -> str:
    return "".join(line for line in value.splitlines(keepends=True) if line.strip() not in owned_names)


class OvsOwnedCleanup:
    """Scoped cleanup and verification; never clears a bridge-wide collection."""

    def __init__(self, registry: OwnedObjectRegistry, runner: CommandRunner | None = None, bridge: str = CORE_BRIDGE) -> None:
        self.registry = registry
        self.runner = runner or SubprocessRunner()
        self.bridge = bridge

    def snapshot(self) -> OvsSnapshot:
        commands = (
            # Packet/byte/duration statistics are expected to change while the
            # scenario runs, so they cannot be part of foreign-object identity.
            ("ovs-ofctl", "-O", OPENFLOW_VERSION, "dump-flows", "--no-stats", self.bridge),
            ("ovs-ofctl", "-O", OPENFLOW_VERSION, "dump-meters", self.bridge),
            ("ovs-ofctl", "-O", OPENFLOW_VERSION, "dump-groups", self.bridge),
            ("ovs-vsctl", "list-ports", self.bridge),
            ("ovs-vsctl", "--format=csv", "--no-headings", "--columns=name", "list", "Mirror"),
        )
        output: list[str] = []
        for args in commands:
            result = self.runner.run(args)
            if result.returncode != 0:
                raise LabSafetyError(f"inventory command failed: {' '.join(args)}: {result.stderr.strip()}")
            output.append(result.stdout)
        return OvsSnapshot(*output)

    def cleanup(self, *, dry_run: bool = False) -> tuple[tuple[str, ...], ...]:
        commands: list[tuple[str, ...]] = [
            ("ovs-ofctl", "-O", OPENFLOW_VERSION, "del-flows", self.bridge, f"cookie={COOKIE_PREFIX}/{COOKIE_MASK}"),
        ]
        commands.extend(("ovs-ofctl", "-O", OPENFLOW_VERSION, "del-meters", self.bridge, f"meter={item}") for item in sorted(self.registry.meter_ids))
        commands.extend(("ovs-ofctl", "-O", OPENFLOW_VERSION, "del-groups", self.bridge, str(item)) for item in sorted(self.registry.group_ids))
        # OVS bridge ``mirrors`` holds UUID references, not names. Resolve the
        # UUID only through the exact reserved name before removing it; a
        # bridge-wide `clear Bridge mirrors` would erase foreign mirrors.
        for name in sorted(self.registry.mirror_names):
            lookup = self.runner.run(("ovs-vsctl", "--bare", "--no-heading", "--columns=_uuid", "find", "Mirror", f"name={name}"))
            if lookup.returncode != 0:
                raise LabSafetyError(f"owned mirror lookup failed: {lookup.stderr.strip()}")
            mirror_ids = tuple(item for item in lookup.stdout.split() if item)
            if len(mirror_ids) > 1:
                raise LabSafetyError("reserved mirror name resolves to multiple objects")
            if mirror_ids:
                mirror_id = mirror_ids[0]
                commands.append(("ovs-vsctl", "--if-exists", "remove", "Bridge", self.bridge, "mirrors", mirror_id))
                commands.append(("ovs-vsctl", "--if-exists", "destroy", "Mirror", mirror_id))
        commands.extend(("ovs-vsctl", "--if-exists", "del-port", self.bridge, item) for item in sorted(self.registry.port_names))
        if not dry_run:
            for args in commands:
                result = self.runner.run(args)
                if result.returncode != 0:
                    raise LabSafetyError(f"owned cleanup failed: {' '.join(args)}: {result.stderr.strip()}")
        return tuple(commands)

    def verify_foreign_survival(self, before: OvsSnapshot, after: OvsSnapshot) -> None:
        if before.foreign_fingerprint != after.foreign_fingerprint:
            raise LabSafetyError("foreign OVS objects changed during BlockFire cleanup")

    def verify_cleanup(self, before: OvsSnapshot, after: OvsSnapshot) -> None:
        """Require both owned-object removal and byte-stable foreign inventory."""
        self.verify_foreign_survival(before, after)
        owned_remaining = (
            _strip_owned_flows(after.flows) != after.flows
            or _strip_owned_numeric(after.meters) != after.meters
            or _strip_owned_numeric(after.groups) != after.groups
            or _strip_owned_names(after.ports, PROJECT_PORT_NAMES) != after.ports
            or _strip_owned_names(after.mirrors, PROJECT_MIRROR_NAMES) != after.mirrors
        )
        if owned_remaining:
            raise LabSafetyError("BlockFire-owned OVS objects remain after cleanup")


class KillSwitch:
    """Ordered, registered-process-only emergency rollback implementation."""

    def __init__(self, cleanup: OvsOwnedCleanup, decision_gate_path: Path) -> None:
        self.cleanup = cleanup
        self.decision_gate_path = decision_gate_path
        self._registered_pids: set[int] = set()

    def register_generator_pid(self, pid: int) -> None:
        if pid <= 1:
            raise LabSafetyError("refusing to register a non-generator pid")
        self._registered_pids.add(pid)

    def trip(
        self,
        *,
        restore_baseline: Callable[[], None],
        verify_connectivity: Callable[[], None],
        checkpoint_and_close_audit: Callable[[], None],
    ) -> None:
        for pid in sorted(self._registered_pids):
            try:
                os.kill(pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
        self._registered_pids.clear()
        self.decision_gate_path.parent.mkdir(parents=True, exist_ok=True)
        self.decision_gate_path.write_text("DISABLED\n", encoding="ascii")
        self.cleanup.cleanup()
        restore_baseline()
        verify_connectivity()
        checkpoint_and_close_audit()
