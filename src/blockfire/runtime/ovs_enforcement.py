"""P2-W06 OpenFlow 1.3 enforcement adapter for the isolated BlockFire lab.

This module intentionally does *not* return ``EnforcementResultV1``.  That
frozen P1 contract is replay-only; live result/schema work is governed by
ADR-010 and remains separate.  The small typed interface below is an internal
P2 command/result boundary, useful for exercising the safety-critical OVS
transaction before a live record contract is accepted.

No command is assembled through a shell.  Flow matches are constructed from
validated values and every destructive operation is restricted to one exact
BlockFire-owned cookie, table, priority, and match.
"""

from __future__ import annotations

import ipaddress
import re
import subprocess
import sys
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import Enum
from pathlib import Path
from typing import Callable, Protocol
from uuid import NAMESPACE_URL, UUID, uuid5

from blockfire.contracts.policy import (
    BarrierVerificationState,
    EnforcementResultV2,
    LiveAppliedState,
    PolicyAction,
    ProbeVerificationState,
    ScopedRollbackState,
)


OPENFLOW_VERSION = "OpenFlow13"
COOKIE_PREFIX = 0xB10CF10000000000
COOKIE_PREFIX_MASK = 0xFFFFFFFF00000000
METER_PREFIX = 0xBF000000
METER_PREFIX_MASK = 0xFF000000
_IDENTIFIER = re.compile(r"^[A-Za-z0-9_.-]+$")
_BARRIER_HELPER = Path(__file__).resolve().parents[3] / "tools" / "of13_barrier.py"


class OvsApplyState(str, Enum):
    """P2-local operation state; not a public runtime schema enum."""

    APPLIED = "APPLIED"
    NOT_APPLIED = "NOT_APPLIED"
    REVOKED = "REVOKED"
    EXPIRED = "EXPIRED"


class OvsRequestedState(str, Enum):
    REQUESTED = "REQUESTED"


class OvsVerificationState(str, Enum):
    VERIFIED = "VERIFIED"
    NOT_VERIFIED = "NOT_VERIFIED"


@dataclass(frozen=True)
class CommandResult:
    """Sanitized outcome of one local ``ovs-ofctl`` invocation."""

    args: tuple[str, ...]
    returncode: int
    stdout: str = ""
    stderr: str = ""


class OvsCommandRunner(Protocol):
    def run(self, args: tuple[str, ...]) -> CommandResult: ...


class OvsOwnershipSink(Protocol):
    """Durable, append-only ownership registry supplied by the lab supervisor."""

    def record_action_uuid(self, action_id: UUID) -> None: ...

    def record_meter(self, meter_id: int) -> None: ...

    def persist(self) -> None: ...


class SubprocessOvsCommandRunner:
    """Production runner; commands are argument vectors and never use a shell."""

    def __init__(self, timeout_seconds: float = 10.0) -> None:
        if timeout_seconds <= 0:
            raise ValueError("OVS command timeout must be positive")
        self.timeout_seconds = timeout_seconds

    def run(self, args: tuple[str, ...]) -> CommandResult:
        try:
            completed = subprocess.run(args, text=True, capture_output=True, check=False, timeout=self.timeout_seconds)
        except (OSError, subprocess.SubprocessError):
            # Do not expose an OS error string through enforcement/audit records:
            # it can contain host-specific paths or other sensitive details.
            return CommandResult(args=args, returncode=127)
        return CommandResult(args=args, returncode=completed.returncode, stdout=completed.stdout, stderr=completed.stderr)


@dataclass(frozen=True)
class OvsNamespaces:
    """The ADR-006 reserved namespaces, centralized to make ownership auditable."""

    # The accepted topology contract names the PEP ``sw-core``.  ADR-006's
    # ``s_core`` was a reference proposal, so defaulting to it would either
    # fail closed or risk targeting a separately named bridge.
    bridge: str = "sw-core"
    safety_table: int = 0
    mitigation_table: int = 10
    baseline_table: int = 20
    mitigation_priority: int = 35000
    monitor_name: str = "bf-monitor"
    monitor_port: str = "bfmon0"
    quarantine_port: str = "bfquar0"

    def __post_init__(self) -> None:
        for value in (self.bridge, self.monitor_name, self.monitor_port, self.quarantine_port):
            if not _IDENTIFIER.fullmatch(value):
                raise ValueError("OVS identifiers must be simple fixed identifiers")
        if (self.safety_table, self.mitigation_table, self.baseline_table) != (0, 10, 20):
            raise ValueError("ADR-006 reserves tables 0, 10, and 20")
        if not 30000 <= self.mitigation_priority <= 39999:
            raise ValueError("dynamic mitigation priority must stay in the ADR-006 range")

    @staticmethod
    def cookie_for(action_id: UUID) -> int:
        return COOKIE_PREFIX | (action_id.int & 0xFFFFFFFF)

    @staticmethod
    def meter_id_for(action_id: UUID) -> int:
        return METER_PREFIX | (action_id.int & 0x00FFFFFF)

    @staticmethod
    def owns_cookie(cookie: int) -> bool:
        return (cookie & COOKIE_PREFIX_MASK) == COOKIE_PREFIX

    @staticmethod
    def owns_meter(meter_id: int) -> bool:
        return (meter_id & METER_PREFIX_MASK) == METER_PREFIX


@dataclass(frozen=True)
class OvsMatch:
    """A narrow IPv4 5-tuple selector for one P2 mitigation action.

    Requiring both endpoints avoids accidentally creating a broad lab-wide
    drop/rate rule.  Ports are legal only for TCP or UDP and cannot be supplied
    as raw OpenFlow snippets.
    """

    source_ipv4: str
    destination_ipv4: str
    protocol: str | None = None
    source_port: int | None = None
    destination_port: int | None = None

    def __post_init__(self) -> None:
        for value in (self.source_ipv4, self.destination_ipv4):
            try:
                parsed = ipaddress.ip_address(value)
            except ValueError as exc:
                raise ValueError("match endpoints must be valid IPv4 addresses") from exc
            if not isinstance(parsed, ipaddress.IPv4Address):
                raise ValueError("P2 OpenFlow adapter currently accepts IPv4 only")
        if self.protocol not in {None, "tcp", "udp", "icmp"}:
            raise ValueError("protocol must be tcp, udp, icmp, or omitted")
        if (self.source_port is not None or self.destination_port is not None) and self.protocol not in {"tcp", "udp"}:
            raise ValueError("transport ports require tcp or udp")
        for value in (self.source_port, self.destination_port):
            if value is not None and not 1 <= value <= 65535:
                raise ValueError("transport ports must be in [1, 65535]")

    def to_openflow(self) -> str:
        fields = ["ip", f"nw_src={self.source_ipv4}", f"nw_dst={self.destination_ipv4}"]
        if self.protocol is not None:
            fields.append(self.protocol)
        if self.source_port is not None:
            fields.append(f"tp_src={self.source_port}")
        if self.destination_port is not None:
            fields.append(f"tp_dst={self.destination_port}")
        return ",".join(fields)


@dataclass(frozen=True)
class OvsEnforcementRequest:
    """Typed input for a single live-lab action, derived upstream from policy."""

    decision_id: UUID
    correlation_id: UUID
    action_id: UUID
    action: PolicyAction
    ttl_seconds: int
    match: OvsMatch
    rate_kbps: int | None = None
    burst_kbps: int | None = None

    def __post_init__(self) -> None:
        if self.action is PolicyAction.ALLOW:
            if self.ttl_seconds != 0 or self.rate_kbps is not None or self.burst_kbps is not None:
                raise ValueError("ALLOW has no dynamic rule, TTL, or meter")
        elif self.action is PolicyAction.QUARANTINE:
            # ADR-006/P2-W09 intentionally gate this action separately.
            if self.ttl_seconds <= 0:
                raise ValueError("QUARANTINE requires a positive TTL")
        else:
            if self.ttl_seconds <= 0:
                raise ValueError("mitigation actions require a positive TTL")
        if self.action is PolicyAction.RATE_LIMIT:
            if self.rate_kbps is None or self.rate_kbps <= 0:
                raise ValueError("RATE_LIMIT requires a positive rate_kbps")
            if self.burst_kbps is not None and self.burst_kbps <= 0:
                raise ValueError("burst_kbps must be positive when supplied")
        elif self.rate_kbps is not None or self.burst_kbps is not None:
            raise ValueError("only RATE_LIMIT may carry meter settings")


@dataclass(frozen=True)
class ProbeOutcome:
    """Result supplied by a lab-specific connectivity/throughput probe."""

    verified: bool
    summary: str


Probe = Callable[[OvsEnforcementRequest], ProbeOutcome]
Clock = Callable[[], datetime]


@dataclass(frozen=True)
class OvsEnforcementResult:
    """P2-local result. It is not ``EnforcementResultV1`` or a public schema."""

    decision_id: UUID
    action_id: UUID
    requested_action: PolicyAction
    requested_at_utc: datetime
    applied_state: OvsApplyState
    verified_state: OvsVerificationState
    ovs_cookie: int
    ovs_table: int
    ovs_priority: int
    ovs_meter_id: int | None
    match: str
    requested_state: OvsRequestedState = OvsRequestedState.REQUESTED
    barrier_requested_at_utc: datetime | None = None
    barrier_replied_at_utc: datetime | None = None
    probe_summary: str | None = None
    expires_at_utc: datetime | None = None
    revoked: bool = False
    idempotent: bool = False
    rollback_attempted: bool = False
    rollback_succeeded: bool | None = None
    decision_to_barrier_ms: float | None = None
    barrier_to_probe_ms: float | None = None
    error_code: str | None = None

    def to_contract(self, request: OvsEnforcementRequest) -> EnforcementResultV2:
        """Materialize the accepted ADR-010 record without V1 coercion."""

        applied = {
            OvsApplyState.APPLIED: LiveAppliedState.APPLIED,
            OvsApplyState.NOT_APPLIED: LiveAppliedState.FAILED if self.error_code else LiveAppliedState.NOT_APPLIED,
            OvsApplyState.REVOKED: LiveAppliedState.REVOKED,
            OvsApplyState.EXPIRED: LiveAppliedState.EXPIRED,
        }[self.applied_state]
        barrier = (
            BarrierVerificationState.NOT_REQUIRED
            if request.action is PolicyAction.ALLOW
            else (BarrierVerificationState.ACKNOWLEDGED if self.barrier_replied_at_utc is not None else BarrierVerificationState.NOT_ACKNOWLEDGED)
        )
        probe = (
            ProbeVerificationState.FAILED
            if self.error_code == "PROBE_FAILED"
            else (ProbeVerificationState.PASSED if self.probe_summary is not None and self.applied_state is OvsApplyState.APPLIED else ProbeVerificationState.NOT_RUN)
        )
        rollback = (
            ScopedRollbackState.SUCCEEDED
            if self.rollback_succeeded is True or self.applied_state in {OvsApplyState.REVOKED, OvsApplyState.EXPIRED}
            else (ScopedRollbackState.FAILED if self.rollback_succeeded is False else ScopedRollbackState.NOT_REQUIRED)
        )
        return EnforcementResultV2(
            record_id=uuid5(NAMESPACE_URL, f"blockfire/p2/enforcement/{self.action_id}/{self.applied_state.value}"),
            correlation_id=request.correlation_id,
            created_at_utc=self.requested_at_utc,
            producer_version="ovs-openflow13-enforcer-v2",
            decision_id=self.decision_id,
            action_id=self.action_id,
            ownership_id=self.action_id,
            idempotency_key=f"ovs-action-{self.action_id}",
            requested_action=self.requested_action,
            enforcement_point_id="sw-core",
            applied_state=applied,
            barrier_state=barrier,
            probe_state=probe,
            rollback_state=rollback,
            ovs_cookie=None if request.action is PolicyAction.ALLOW else f"0x{self.ovs_cookie:016x}",
            ovs_table=None if request.action is PolicyAction.ALLOW else self.ovs_table,
            ovs_priority=None if request.action is PolicyAction.ALLOW else self.ovs_priority,
            ovs_meter_id=self.ovs_meter_id,
            match_description=None if request.action is PolicyAction.ALLOW else self.match,
            barrier_requested_at_utc=self.barrier_requested_at_utc,
            barrier_replied_at_utc=self.barrier_replied_at_utc,
            probe_result=self.probe_summary,
            decision_to_barrier_ms=self.decision_to_barrier_ms,
            barrier_to_probe_ms=self.barrier_to_probe_ms,
            rollback_verified_at_utc=self.requested_at_utc if rollback is ScopedRollbackState.SUCCEEDED else None,
            expires_at_utc=self.expires_at_utc,
            revoked=self.revoked,
            error_code=self.error_code,
        )


@dataclass(frozen=True)
class _ActiveAction:
    request: OvsEnforcementRequest
    cookie: int
    meter_id: int | None
    expires_at_utc: datetime
    decision_to_barrier_ms: float
    barrier_to_probe_ms: float
    probe_summary: str
    barrier_requested_at_utc: datetime
    barrier_replied_at_utc: datetime


@dataclass
class OvsEnforcer:
    """Fail-closed OVS 1.3 action manager for an explicitly enabled lab only."""

    runner: OvsCommandRunner
    probe: Probe | None
    namespaces: OvsNamespaces = field(default_factory=OvsNamespaces)
    ownership_sink: OvsOwnershipSink | None = None
    lab_mode: bool = False
    clock: Clock = lambda: datetime.now(UTC)
    monotonic_clock: Callable[[], float] = time.monotonic
    _active: dict[UUID, _ActiveAction] = field(default_factory=dict, init=False)

    def apply(self, request: OvsEnforcementRequest) -> OvsEnforcementResult:
        """Apply one action, barrier it, then require a passed network probe.

        A failed command, barrier, or probe triggers a best-effort rollback of
        only this action's exact owned objects.  QUARANTINE deliberately makes
        no OVS change until P2-W09's independent isolation gate is complete.
        """

        now = self._now()
        decision_monotonic = self.monotonic_clock()
        cookie = self.namespaces.cookie_for(request.action_id)
        meter_id = self.namespaces.meter_id_for(request.action_id) if request.action is PolicyAction.RATE_LIMIT else None
        common = dict(
            decision_id=request.decision_id,
            action_id=request.action_id,
            requested_action=request.action,
            requested_at_utc=now,
            ovs_cookie=cookie,
            ovs_table=self.namespaces.mitigation_table,
            ovs_priority=self.namespaces.mitigation_priority,
            ovs_meter_id=meter_id,
            match=request.match.to_openflow(),
        )
        if not self.lab_mode:
            return OvsEnforcementResult(**common, applied_state=OvsApplyState.NOT_APPLIED, verified_state=OvsVerificationState.NOT_VERIFIED, error_code="LAB_MODE_REQUIRED")
        if request.action is PolicyAction.QUARANTINE:
            return OvsEnforcementResult(**common, applied_state=OvsApplyState.NOT_APPLIED, verified_state=OvsVerificationState.NOT_VERIFIED, error_code="QUARANTINE_GATE_REQUIRED")
        if self.probe is None:
            return OvsEnforcementResult(**common, applied_state=OvsApplyState.NOT_APPLIED, verified_state=OvsVerificationState.NOT_VERIFIED, error_code="PROBE_REQUIRED")

        current = self._active.get(request.action_id)
        if current is not None and current.request == request and current.expires_at_utc > now:
            return OvsEnforcementResult(
                **common,
                applied_state=OvsApplyState.APPLIED,
                verified_state=OvsVerificationState.VERIFIED,
                expires_at_utc=current.expires_at_utc,
                idempotent=True,
                decision_to_barrier_ms=current.decision_to_barrier_ms,
                barrier_to_probe_ms=current.barrier_to_probe_ms,
                probe_summary=current.probe_summary,
                barrier_requested_at_utc=current.barrier_requested_at_utc,
                barrier_replied_at_utc=current.barrier_replied_at_utc,
            )
        if current is not None:
            # One action ID owns one exact scope.  Reusing it for a different
            # action/match must never leave a second rule behind.
            return OvsEnforcementResult(
                **common,
                applied_state=OvsApplyState.NOT_APPLIED,
                verified_state=OvsVerificationState.NOT_VERIFIED,
                error_code="ACTION_ID_CONFLICT",
            )
        if any(active.cookie == cookie for active in self._active.values()):
            # ADR-006 encodes the action identity in the cookie's lower 32
            # bits.  A UUID collision in that bounded namespace must not
            # install a second rule which cleanup could not distinguish.
            return OvsEnforcementResult(
                **common,
                applied_state=OvsApplyState.NOT_APPLIED,
                verified_state=OvsVerificationState.NOT_VERIFIED,
                error_code="ACTION_COOKIE_COLLISION",
            )

        if request.action is PolicyAction.ALLOW:
            outcome = self.probe(request)
            return OvsEnforcementResult(
                **common,
                applied_state=OvsApplyState.APPLIED,
                verified_state=OvsVerificationState.VERIFIED if outcome.verified else OvsVerificationState.NOT_VERIFIED,
                probe_summary=outcome.summary,
                error_code=None if outcome.verified else "PROBE_FAILED",
            )

        # Persist ownership before the first mutable command.  If the
        # supervisor crashes after this point, the kill switch still knows the
        # exact cookie/meter it may remove.  Revoked IDs intentionally stay in
        # the append-only registry; repeated exact cleanup is idempotent.
        if not self._record_ownership(request.action_id, meter_id):
            return OvsEnforcementResult(**common, applied_state=OvsApplyState.NOT_APPLIED, verified_state=OvsVerificationState.NOT_VERIFIED, error_code="OWNERSHIP_RECORD_FAILED")

        if request.action is PolicyAction.RATE_LIMIT and not self._add_meter(meter_id, request):
            return OvsEnforcementResult(**common, applied_state=OvsApplyState.NOT_APPLIED, verified_state=OvsVerificationState.NOT_VERIFIED, error_code="METER_ADD_FAILED")
        if not self._add_flow(cookie, meter_id, request):
            self._delete_meter(meter_id)
            return OvsEnforcementResult(**common, applied_state=OvsApplyState.NOT_APPLIED, verified_state=OvsVerificationState.NOT_VERIFIED, rollback_attempted=meter_id is not None, error_code="FLOW_ADD_FAILED")

        barrier_requested = self._now()
        barrier = self._barrier()
        barrier_replied = self._now() if barrier.returncode == 0 else None
        barrier_monotonic = self.monotonic_clock() if barrier.returncode == 0 else None
        if barrier.returncode != 0:
            rollback_succeeded = self._rollback(cookie, meter_id, request.match)
            return OvsEnforcementResult(
                **common,
                applied_state=OvsApplyState.NOT_APPLIED,
                verified_state=OvsVerificationState.NOT_VERIFIED,
                barrier_requested_at_utc=barrier_requested,
                rollback_attempted=True,
                rollback_succeeded=rollback_succeeded,
                error_code="BARRIER_FAILED" if rollback_succeeded else "ROLLBACK_FAILED",
            )

        outcome = self.probe(request)
        probe_monotonic = self.monotonic_clock()
        if not outcome.verified:
            rollback_succeeded = self._rollback(cookie, meter_id, request.match)
            return OvsEnforcementResult(
                **common,
                applied_state=OvsApplyState.NOT_APPLIED,
                verified_state=OvsVerificationState.NOT_VERIFIED,
                barrier_requested_at_utc=barrier_requested,
                barrier_replied_at_utc=barrier_replied,
                probe_summary=outcome.summary,
                rollback_attempted=True,
                rollback_succeeded=rollback_succeeded,
                error_code="PROBE_FAILED" if rollback_succeeded else "ROLLBACK_FAILED",
            )

        expires_at = now + timedelta(seconds=request.ttl_seconds)
        decision_to_barrier_ms = (barrier_monotonic - decision_monotonic) * 1000
        barrier_to_probe_ms = (probe_monotonic - barrier_monotonic) * 1000
        self._active[request.action_id] = _ActiveAction(
            request, cookie, meter_id, expires_at, decision_to_barrier_ms, barrier_to_probe_ms, outcome.summary,
            barrier_requested, barrier_replied
        )
        return OvsEnforcementResult(
            **common,
            applied_state=OvsApplyState.APPLIED,
            verified_state=OvsVerificationState.VERIFIED,
            barrier_requested_at_utc=barrier_requested,
            barrier_replied_at_utc=barrier_replied,
            probe_summary=outcome.summary,
            expires_at_utc=expires_at,
            decision_to_barrier_ms=decision_to_barrier_ms,
            barrier_to_probe_ms=barrier_to_probe_ms,
        )

    def revoke(self, action_id: UUID, *, expired: bool = False) -> OvsEnforcementResult | None:
        """Remove exactly one recorded action; never sweep foreign OVS objects."""

        active = self._active.get(action_id)
        if active is None:
            return None
        now = self._now()
        request = active.request
        if not self.lab_mode:
            return self._result_from_active(active, now, OvsApplyState.NOT_APPLIED, OvsVerificationState.NOT_VERIFIED, error_code="LAB_MODE_REQUIRED")
        success = self._rollback(active.cookie, active.meter_id, request.match)
        if not success:
            return self._result_from_active(active, now, OvsApplyState.NOT_APPLIED, OvsVerificationState.NOT_VERIFIED, rollback_attempted=True, error_code="ROLLBACK_FAILED")
        del self._active[action_id]
        return self._result_from_active(
            active,
            now,
            OvsApplyState.EXPIRED if expired else OvsApplyState.REVOKED,
            OvsVerificationState.VERIFIED,
            revoked=True,
            rollback_succeeded=True,
        )

    def revoke_expired(self) -> tuple[OvsEnforcementResult, ...]:
        """Reap expired flow-associated meters; call from the lab supervisor."""

        now = self._now()
        results = []
        for action_id, active in tuple(self._active.items()):
            if active.expires_at_utc <= now:
                result = self.revoke(action_id, expired=True)
                if result is not None:
                    results.append(result)
        return tuple(results)

    def _result_from_active(
        self,
        active: _ActiveAction,
        now: datetime,
        applied_state: OvsApplyState,
        verified_state: OvsVerificationState,
        **kwargs: object,
    ) -> OvsEnforcementResult:
        return OvsEnforcementResult(
            decision_id=active.request.decision_id,
            action_id=active.request.action_id,
            requested_action=active.request.action,
            requested_at_utc=now,
            applied_state=applied_state,
            verified_state=verified_state,
            ovs_cookie=active.cookie,
            ovs_table=self.namespaces.mitigation_table,
            ovs_priority=self.namespaces.mitigation_priority,
            ovs_meter_id=active.meter_id,
            match=active.request.match.to_openflow(),
            expires_at_utc=active.expires_at_utc,
            **kwargs,
        )

    def _flow(self, cookie: int, meter_id: int | None, match: OvsMatch, ttl_seconds: int) -> str:
        actions = "drop" if meter_id is None else f"meter:{meter_id},goto_table:{self.namespaces.baseline_table}"
        return (
            f"cookie=0x{cookie:016x},table={self.namespaces.mitigation_table},priority={self.namespaces.mitigation_priority},"
            f"hard_timeout={ttl_seconds},idle_timeout=0,{match.to_openflow()},actions={actions}"
        )

    def _selector(self, cookie: int, match: OvsMatch) -> str:
        return (
            f"cookie=0x{cookie:016x}/0xffffffffffffffff,table={self.namespaces.mitigation_table},"
            f"priority={self.namespaces.mitigation_priority},{match.to_openflow()}"
        )

    def _add_flow(self, cookie: int, meter_id: int | None, request: OvsEnforcementRequest) -> bool:
        return self._run("add-flow", self.namespaces.bridge, self._flow(cookie, meter_id, request.match, request.ttl_seconds)).returncode == 0

    def _add_meter(self, meter_id: int | None, request: OvsEnforcementRequest) -> bool:
        if meter_id is None or request.rate_kbps is None or not self.namespaces.owns_meter(meter_id):
            return False
        burst = request.burst_kbps if request.burst_kbps is not None else request.rate_kbps
        meter = f"meter={meter_id},kbps,burst,stats,bands=type=drop,rate={request.rate_kbps},burst_size={burst}"
        return self._run("add-meter", self.namespaces.bridge, meter).returncode == 0

    def _rollback(self, cookie: int, meter_id: int | None, match: OvsMatch) -> bool:
        # Delete the exact owned flow first.  A meter is removed only after the
        # associated flow deletion succeeds, preserving a safe failure state.
        if not self.namespaces.owns_cookie(cookie):
            return False
        flow_ok = self._run("--strict", "del-flows", self.namespaces.bridge, self._selector(cookie, match)).returncode == 0
        meter_ok = flow_ok and (meter_id is None or self._delete_meter(meter_id))
        # Flow deletion is itself an OpenFlow modification.  The final barrier
        # acknowledges both the exact flow delete and, when present, meter
        # removal before we report rollback/revocation as verified.
        barrier_ok = meter_ok and self._barrier().returncode == 0
        return flow_ok and meter_ok and barrier_ok

    def _delete_meter(self, meter_id: int | None) -> bool:
        if meter_id is None:
            return True
        if not self.namespaces.owns_meter(meter_id):
            return False
        return self._run("del-meters", self.namespaces.bridge, f"meter={meter_id}").returncode == 0

    def _record_ownership(self, action_id: UUID, meter_id: int | None) -> bool:
        if self.ownership_sink is None:
            return True
        try:
            self.ownership_sink.record_action_uuid(action_id)
            if meter_id is not None:
                self.ownership_sink.record_meter(meter_id)
            self.ownership_sink.persist()
        except Exception:
            # Registry failures are a pre-mutation safety gate.  Do not leak a
            # filesystem/host error through the caller's result.
            return False
        return True

    def _run(self, *operation: str) -> CommandResult:
        return self.runner.run(("ovs-ofctl", "-O", OPENFLOW_VERSION, *operation))

    def _barrier(self) -> CommandResult:
        """Use the raw OF1.3 helper: ``ovs-ofctl`` has no barrier subcommand."""

        return self.runner.run(
            (sys.executable, str(_BARRIER_HELPER), "--socket", f"/var/run/openvswitch/{self.namespaces.bridge}.mgmt")
        )

    def _now(self) -> datetime:
        now = self.clock()
        if now.tzinfo is None or now.utcoffset() != timedelta(0):
            raise ValueError("enforcer clock must return timezone-aware UTC")
        return now
