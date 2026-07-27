"""T-NET-002/003 unit-safe coverage for the P2 OpenFlow 1.3 adapter."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
import subprocess
import unittest
from unittest.mock import patch
from uuid import UUID

from blockfire.contracts.policy import PolicyAction
from blockfire.runtime.ovs_enforcement import (
    COOKIE_PREFIX,
    METER_PREFIX,
    CommandResult,
    OvsApplyState,
    OvsEnforcementRequest,
    OvsEnforcer,
    OvsMatch,
    OvsNamespaces,
    OvsVerificationState,
    ProbeOutcome,
    SubprocessOvsCommandRunner,
)


BASE = datetime(2026, 7, 27, 12, tzinfo=UTC)
ACTION = UUID("00000000-0000-0000-0000-000000001234")
DECISION = UUID("00000000-0000-0000-0000-000000005678")


class FakeRunner:
    def __init__(self, fail_at: str | None = None) -> None:
        self.calls: list[tuple[str, ...]] = []
        self.fail_at = fail_at

    def run(self, args: tuple[str, ...]) -> CommandResult:
        self.calls.append(args)
        operation = "raw-barrier" if args[1].endswith("of13_barrier.py") else (args[3] if len(args) > 3 else "")
        return CommandResult(args, 1 if operation == self.fail_at else 0)


def operations(calls: list[tuple[str, ...]]) -> list[str]:
    return ["raw-barrier" if call[1].endswith("of13_barrier.py") else call[3] for call in calls]


class MovingClock:
    def __init__(self) -> None:
        self.value = BASE

    def __call__(self) -> datetime:
        return self.value


class FakeOwnershipSink:
    def __init__(self, fail: bool = False) -> None:
        self.events: list[tuple[str, object]] = []
        self.fail = fail

    def record_action_uuid(self, action_id: UUID) -> None:
        self.events.append(("action", action_id))

    def record_meter(self, meter_id: int) -> None:
        self.events.append(("meter", meter_id))

    def persist(self) -> None:
        self.events.append(("persist", ""))
        if self.fail:
            raise OSError("disposable test failure")


def allow_probe(_: OvsEnforcementRequest) -> ProbeOutcome:
    return ProbeOutcome(True, "lab probe passed")


def deny_probe(_: OvsEnforcementRequest) -> ProbeOutcome:
    return ProbeOutcome(False, "lab probe failed")


def request(action: PolicyAction, **kwargs: object) -> OvsEnforcementRequest:
    defaults: dict[str, object] = {
        "decision_id": DECISION,
        "correlation_id": UUID("00000000-0000-0000-0000-00000000c0de"),
        "action_id": ACTION,
        "action": action,
        "ttl_seconds": 30 if action is not PolicyAction.ALLOW else 0,
        "match": OvsMatch("10.77.40.11", "10.77.20.21", "tcp", 40123, 5432),
    }
    if action is PolicyAction.RATE_LIMIT:
        defaults["rate_kbps"] = 1000
        defaults["burst_kbps"] = 500
    defaults.update(kwargs)
    return OvsEnforcementRequest(**defaults)  # type: ignore[arg-type]


class OvsEnforcerTests(unittest.TestCase):
    def test_namespace_constants_are_exact_and_action_owned(self) -> None:
        namespaces = OvsNamespaces()
        self.assertEqual(namespaces.bridge, "sw-core")
        cookie = namespaces.cookie_for(ACTION)
        meter = namespaces.meter_id_for(ACTION)
        self.assertEqual(cookie & 0xFFFFFFFF00000000, COOKIE_PREFIX)
        self.assertEqual(meter & 0xFF000000, METER_PREFIX)
        self.assertTrue(namespaces.owns_cookie(cookie))
        self.assertTrue(namespaces.owns_meter(meter))
        self.assertFalse(namespaces.owns_cookie(0x1234000000000000))
        self.assertFalse(namespaces.owns_meter(0x12000000))

    def test_block_adds_of13_scoped_ttl_flow_barriers_and_probes(self) -> None:
        runner = FakeRunner()
        result = OvsEnforcer(runner, allow_probe, lab_mode=True, clock=MovingClock()).apply(request(PolicyAction.BLOCK))
        self.assertEqual(result.applied_state, OvsApplyState.APPLIED)
        self.assertEqual(result.verified_state, OvsVerificationState.VERIFIED)
        self.assertIsNotNone(result.barrier_replied_at_utc)
        self.assertEqual(operations(runner.calls), ["add-flow", "raw-barrier"])
        self.assertEqual(runner.calls[0][:3], ("ovs-ofctl", "-O", "OpenFlow13"))
        self.assertEqual(runner.calls[1][2:], ("--socket", "/var/run/openvswitch/sw-core.mgmt"))
        flow = runner.calls[0][-1]
        self.assertIn("table=10", flow)
        self.assertIn("priority=35000", flow)
        self.assertIn("hard_timeout=30", flow)
        self.assertIn("actions=drop", flow)
        self.assertIn("nw_src=10.77.40.11", flow)

    def test_rate_limit_uses_reserved_meter_then_flow_and_can_revoke(self) -> None:
        runner = FakeRunner()
        enforcer = OvsEnforcer(runner, allow_probe, lab_mode=True, clock=MovingClock())
        result = enforcer.apply(request(PolicyAction.RATE_LIMIT))
        self.assertEqual(result.applied_state, OvsApplyState.APPLIED)
        self.assertTrue(OvsNamespaces.owns_meter(result.ovs_meter_id or 0))
        self.assertEqual(operations(runner.calls), ["add-meter", "add-flow", "raw-barrier"])
        self.assertIn("meter:", runner.calls[1][-1])
        revoked = enforcer.revoke(ACTION)
        self.assertIsNotNone(revoked)
        assert revoked is not None
        self.assertEqual(revoked.applied_state, OvsApplyState.REVOKED)
        self.assertTrue(revoked.revoked)
        self.assertEqual(operations(runner.calls[-3:]), ["--strict", "del-meters", "raw-barrier"])
        delete_flow = runner.calls[-3][-1]
        self.assertIn("cookie=0xb10cf10000001234/0xffffffffffffffff", delete_flow)
        self.assertNotIn("cookie=0xb10cf10000000000/0xffffffff00000000", delete_flow)

    def test_rate_limit_flow_failure_removes_only_its_new_meter(self) -> None:
        runner = FakeRunner(fail_at="add-flow")
        result = OvsEnforcer(runner, allow_probe, lab_mode=True, clock=MovingClock()).apply(request(PolicyAction.RATE_LIMIT))
        self.assertEqual(result.error_code, "FLOW_ADD_FAILED")
        self.assertTrue(result.rollback_attempted)
        self.assertEqual([call[3] for call in runner.calls], ["add-meter", "add-flow", "del-meters"])

    def test_probe_failure_rolls_back_exact_flow_and_meter_after_barrier(self) -> None:
        runner = FakeRunner()
        result = OvsEnforcer(runner, deny_probe, lab_mode=True, clock=MovingClock()).apply(request(PolicyAction.RATE_LIMIT))
        self.assertEqual(result.error_code, "PROBE_FAILED")
        self.assertTrue(result.rollback_attempted)
        self.assertEqual(operations(runner.calls), ["add-meter", "add-flow", "raw-barrier", "--strict", "del-meters", "raw-barrier"])

    def test_barrier_failure_rolls_back_exact_flow(self) -> None:
        runner = FakeRunner(fail_at="raw-barrier")
        result = OvsEnforcer(runner, allow_probe, lab_mode=True, clock=MovingClock()).apply(request(PolicyAction.BLOCK))
        # The control path is still unavailable when the rollback barrier is
        # attempted, so this cannot be represented as a successful rollback.
        self.assertEqual(result.error_code, "ROLLBACK_FAILED")
        self.assertTrue(result.rollback_attempted)
        self.assertEqual(operations(runner.calls), ["add-flow", "raw-barrier", "--strict", "raw-barrier"])

    def test_allow_is_verified_without_a_dynamic_ovs_rule(self) -> None:
        runner = FakeRunner()
        result = OvsEnforcer(runner, allow_probe, lab_mode=True, clock=MovingClock()).apply(request(PolicyAction.ALLOW))
        self.assertEqual(result.applied_state, OvsApplyState.APPLIED)
        self.assertEqual(result.verified_state, OvsVerificationState.VERIFIED)
        self.assertEqual(runner.calls, [])

    def test_lab_mode_probe_and_quarantine_gates_make_no_change(self) -> None:
        runner = FakeRunner()
        disabled = OvsEnforcer(runner, allow_probe, lab_mode=False, clock=MovingClock()).apply(request(PolicyAction.BLOCK))
        no_probe = OvsEnforcer(runner, None, lab_mode=True, clock=MovingClock()).apply(request(PolicyAction.BLOCK))
        quarantine = OvsEnforcer(runner, allow_probe, lab_mode=True, clock=MovingClock()).apply(request(PolicyAction.QUARANTINE))
        self.assertEqual((disabled.error_code, no_probe.error_code, quarantine.error_code), ("LAB_MODE_REQUIRED", "PROBE_REQUIRED", "QUARANTINE_GATE_REQUIRED"))
        self.assertEqual(runner.calls, [])

    def test_repeated_request_is_idempotent_and_expired_rate_meter_is_reaped(self) -> None:
        runner = FakeRunner()
        clock = MovingClock()
        enforcer = OvsEnforcer(runner, allow_probe, lab_mode=True, clock=clock)
        first = enforcer.apply(request(PolicyAction.RATE_LIMIT))
        repeated = enforcer.apply(request(PolicyAction.RATE_LIMIT))
        self.assertTrue(first.verified_state is OvsVerificationState.VERIFIED)
        self.assertTrue(repeated.idempotent)
        self.assertIsNotNone(repeated.to_contract(request(PolicyAction.RATE_LIMIT)).decision_to_barrier_ms)
        self.assertEqual(len(runner.calls), 3)
        clock.value += timedelta(seconds=31)
        expired = enforcer.revoke_expired()
        self.assertEqual(len(expired), 1)
        self.assertEqual(expired[0].applied_state, OvsApplyState.EXPIRED)
        self.assertEqual(operations(runner.calls[-3:]), ["--strict", "del-meters", "raw-barrier"])

    def test_match_rejects_raw_openflow_and_unsafe_port_combinations(self) -> None:
        with self.assertRaises(ValueError):
            OvsMatch("10.77.40.11,actions=drop", "10.77.20.21")
        with self.assertRaises(ValueError):
            OvsMatch("10.77.40.11", "10.77.20.21", "icmp", destination_port=8)
        with self.assertRaises(ValueError):
            request(PolicyAction.RATE_LIMIT, rate_kbps=0)

    def test_action_id_cannot_be_reused_for_a_different_scope(self) -> None:
        runner = FakeRunner()
        enforcer = OvsEnforcer(runner, allow_probe, lab_mode=True, clock=MovingClock())
        enforcer.apply(request(PolicyAction.BLOCK))
        conflict = enforcer.apply(request(PolicyAction.BLOCK, match=OvsMatch("10.77.40.11", "10.77.20.22", "tcp", 40123, 9443)))
        self.assertEqual(conflict.error_code, "ACTION_ID_CONFLICT")
        self.assertEqual(len(runner.calls), 2)

    def test_distinct_uuid_with_same_cookie_lower_bits_is_refused(self) -> None:
        runner = FakeRunner()
        enforcer = OvsEnforcer(runner, allow_probe, lab_mode=True, clock=MovingClock())
        enforcer.apply(request(PolicyAction.BLOCK))
        colliding_id = UUID("99999999-9999-9999-9999-000000001234")
        collision = enforcer.apply(request(PolicyAction.BLOCK, action_id=colliding_id))
        self.assertEqual(collision.error_code, "ACTION_COOKIE_COLLISION")
        self.assertEqual(len(runner.calls), 2)

    def test_subprocess_timeout_is_a_sanitized_failed_command(self) -> None:
        with patch("blockfire.runtime.ovs_enforcement.subprocess.run", side_effect=subprocess.TimeoutExpired("ovs-ofctl", 10)):
            result = SubprocessOvsCommandRunner().run(("ovs-ofctl", "-O", "OpenFlow13", "barrier", "sw-core"))
        self.assertEqual(result.returncode, 127)
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr, "")

    def test_ownership_is_durable_before_mutation_and_failure_fails_closed(self) -> None:
        runner = FakeRunner()
        sink = FakeOwnershipSink()
        result = OvsEnforcer(runner, allow_probe, ownership_sink=sink, lab_mode=True, clock=MovingClock()).apply(request(PolicyAction.RATE_LIMIT))
        self.assertEqual(result.applied_state, OvsApplyState.APPLIED)
        self.assertEqual([event[0] for event in sink.events], ["action", "meter", "persist"])

        failed_runner = FakeRunner()
        failed = OvsEnforcer(failed_runner, allow_probe, ownership_sink=FakeOwnershipSink(fail=True), lab_mode=True, clock=MovingClock()).apply(request(PolicyAction.BLOCK))
        self.assertEqual(failed.error_code, "OWNERSHIP_RECORD_FAILED")
        self.assertEqual(failed_runner.calls, [])

    def test_successful_live_operation_materializes_strict_v2_with_durations(self) -> None:
        result = OvsEnforcer(FakeRunner(), allow_probe, lab_mode=True, clock=MovingClock()).apply(request(PolicyAction.BLOCK))
        record = result.to_contract(request(PolicyAction.BLOCK))
        self.assertEqual(record.schema_name, "EnforcementResultV2")
        self.assertEqual(record.applied_state.value, "APPLIED")
        self.assertIsNotNone(record.decision_to_barrier_ms)
        self.assertIsNotNone(record.barrier_to_probe_ms)
