"""P1-W05 strict deterministic-policy and replay-enforcement contracts."""

from __future__ import annotations

from datetime import datetime, timedelta
from enum import Enum
from typing import Annotated, Literal
from uuid import UUID

from pydantic import AwareDatetime, Field, field_validator, model_validator

from .common import RuntimeRecordV1, RuntimeRecordV2, SCHEMA_VERSION_V1, SCHEMA_VERSION_V2
from .context import NonEmptyString


class PolicyAction(str, Enum):
    ALLOW = "ALLOW"
    BLOCK = "BLOCK"
    RATE_LIMIT = "RATE_LIMIT"
    QUARANTINE = "QUARANTINE"


class PolicyScope(str, Enum):
    FLOW = "FLOW"


class PolicyKind(str, Enum):
    DETERMINISTIC = "DETERMINISTIC"


class PolicyRulePath(str, Enum):
    MANAGEMENT_CONTROL_SAFETY = "MANAGEMENT_CONTROL_SAFETY"
    FORBIDDEN_PATH = "FORBIDDEN_PATH"
    EVIDENCE_UNAVAILABLE = "EVIDENCE_UNAVAILABLE"
    KNOWN_ATTACK_THRESHOLD = "KNOWN_ATTACK_THRESHOLD"
    OOD_ANOMALY_THRESHOLD = "OOD_ANOMALY_THRESHOLD"
    ACCESS_CONTEXT_RISK = "ACCESS_CONTEXT_RISK"
    BASELINE_ALLOW = "BASELINE_ALLOW"


class PolicyReasonCode(str, Enum):
    MANAGEMENT_CONTROL_SAFETY = "MANAGEMENT_CONTROL_SAFETY"
    FORBIDDEN_PATH = "FORBIDDEN_PATH"
    EVIDENCE_UNAVAILABLE = "EVIDENCE_UNAVAILABLE"
    KNOWN_ATTACK_THRESHOLD = "KNOWN_ATTACK_THRESHOLD"
    OOD_ANOMALY_THRESHOLD = "OOD_ANOMALY_THRESHOLD"
    ACCESS_CONTEXT_RISK = "ACCESS_CONTEXT_RISK"
    BASELINE_ALLOW = "BASELINE_ALLOW"


class EnforcementBackend(str, Enum):
    NULL = "NULL"


class RequestedState(str, Enum):
    REQUESTED = "REQUESTED"


class AppliedState(str, Enum):
    NOT_APPLIED = "NOT_APPLIED"


class VerifiedState(str, Enum):
    NOT_VERIFIED = "NOT_VERIFIED"


class EnforcementResultV1(RuntimeRecordV1):
    """Replay result; it records a requested action without applying a rule."""

    schema_name: Literal["EnforcementResultV1"] = "EnforcementResultV1"
    schema_version: Literal[SCHEMA_VERSION_V1] = SCHEMA_VERSION_V1

    decision_id: UUID
    action_id: UUID
    requested_action: PolicyAction
    backend: EnforcementBackend
    enforcement_point_id: NonEmptyString
    requested_state: RequestedState
    applied_state: AppliedState
    verified_state: VerifiedState
    ovs_cookie: str | None = None
    ovs_table: Annotated[int, Field(strict=True, ge=0)] | None = None
    ovs_priority: Annotated[int, Field(strict=True, ge=0)] | None = None
    ovs_meter_id: Annotated[int, Field(strict=True, ge=0)] | None = None
    match_description: NonEmptyString | None = None
    barrier_requested_at_utc: AwareDatetime | None = None
    barrier_replied_at_utc: AwareDatetime | None = None
    probe_result: NonEmptyString | None = None
    expires_at_utc: AwareDatetime | None = None
    revoked: bool = False
    error_code: NonEmptyString | None = None

    @field_validator("barrier_requested_at_utc", "barrier_replied_at_utc", "expires_at_utc")
    @classmethod
    def require_optional_utc(cls, value: datetime | None) -> datetime | None:
        if value is not None and value.utcoffset() != timedelta(0):
            raise ValueError("timestamps must be timezone-aware UTC")
        return value

    @model_validator(mode="after")
    def require_null_enforcement_semantics(self) -> "EnforcementResultV1":
        if self.backend is EnforcementBackend.NULL:
            if self.requested_state is not RequestedState.REQUESTED:
                raise ValueError("NullEnforcer must record a requested action")
            if self.applied_state is not AppliedState.NOT_APPLIED or self.verified_state is not VerifiedState.NOT_VERIFIED:
                raise ValueError("NullEnforcer cannot claim application or verification")
            ovs_fields = (
                self.ovs_cookie,
                self.ovs_table,
                self.ovs_priority,
                self.ovs_meter_id,
                self.match_description,
                self.barrier_requested_at_utc,
                self.barrier_replied_at_utc,
                self.probe_result,
                self.expires_at_utc,
            )
            if any(value is not None for value in ovs_fields) or self.revoked:
                raise ValueError("NullEnforcer must not claim OVS state")
        if self.barrier_requested_at_utc is not None and self.barrier_replied_at_utc is not None:
            if self.barrier_replied_at_utc < self.barrier_requested_at_utc:
                raise ValueError("barrier reply cannot precede request")
        return self


class LiveEnforcementBackend(str, Enum):
    OVS_OPENFLOW13 = "OVS_OPENFLOW13"


class LiveRequestedState(str, Enum):
    REQUESTED = "REQUESTED"


class LiveAppliedState(str, Enum):
    APPLIED = "APPLIED"
    NOT_APPLIED = "NOT_APPLIED"
    FAILED = "FAILED"
    REVOKED = "REVOKED"
    EXPIRED = "EXPIRED"


class BarrierVerificationState(str, Enum):
    ACKNOWLEDGED = "ACKNOWLEDGED"
    NOT_ACKNOWLEDGED = "NOT_ACKNOWLEDGED"
    NOT_REQUIRED = "NOT_REQUIRED"


class ProbeVerificationState(str, Enum):
    PASSED = "PASSED"
    FAILED = "FAILED"
    NOT_RUN = "NOT_RUN"


class ScopedRollbackState(str, Enum):
    NOT_REQUIRED = "NOT_REQUIRED"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"


class EnforcementResultV2(RuntimeRecordV2):
    """ADR-010 live-lab result; never coerced to the replay-only V1 record."""

    schema_name: Literal["EnforcementResultV2"] = "EnforcementResultV2"
    schema_version: Literal[SCHEMA_VERSION_V2] = SCHEMA_VERSION_V2

    decision_id: UUID
    action_id: UUID
    ownership_id: UUID
    idempotency_key: NonEmptyString
    requested_action: PolicyAction
    backend: Literal[LiveEnforcementBackend.OVS_OPENFLOW13] = LiveEnforcementBackend.OVS_OPENFLOW13
    enforcement_point_id: NonEmptyString
    requested_state: Literal[LiveRequestedState.REQUESTED] = LiveRequestedState.REQUESTED
    applied_state: LiveAppliedState
    barrier_state: BarrierVerificationState
    probe_state: ProbeVerificationState
    rollback_state: ScopedRollbackState
    ovs_cookie: Annotated[str, Field(pattern=r"^0x[0-9a-f]{16}$")] | None = None
    ovs_table: Annotated[int, Field(strict=True, ge=0)] | None = None
    ovs_priority: Annotated[int, Field(strict=True, ge=0)] | None = None
    ovs_meter_id: Annotated[int, Field(strict=True, ge=0, le=0xFFFFFFFF)] | None = None
    match_description: NonEmptyString | None = None
    barrier_requested_at_utc: AwareDatetime | None = None
    barrier_replied_at_utc: AwareDatetime | None = None
    probe_result: NonEmptyString | None = None
    decision_to_barrier_ms: Annotated[float, Field(strict=True, ge=0.0)] | None = None
    barrier_to_probe_ms: Annotated[float, Field(strict=True, ge=0.0)] | None = None
    rollback_verified_at_utc: AwareDatetime | None = None
    expires_at_utc: AwareDatetime | None = None
    revoked: bool = False
    error_code: NonEmptyString | None = None

    @field_validator("barrier_requested_at_utc", "barrier_replied_at_utc", "rollback_verified_at_utc", "expires_at_utc")
    @classmethod
    def require_optional_utc(cls, value: datetime | None) -> datetime | None:
        if value is not None and value.utcoffset() != timedelta(0):
            raise ValueError("timestamps must be timezone-aware UTC")
        return value

    @model_validator(mode="after")
    def require_live_semantics(self) -> "EnforcementResultV2":
        dynamic = self.requested_action in {PolicyAction.BLOCK, PolicyAction.RATE_LIMIT, PolicyAction.QUARANTINE}
        ovs_fields = (self.ovs_cookie, self.ovs_table, self.ovs_priority, self.match_description)
        if dynamic and any(value is None for value in ovs_fields):
            raise ValueError("dynamic live action requires exact OVS ownership and match metadata")
        if self.requested_action is PolicyAction.RATE_LIMIT and self.ovs_meter_id is None:
            raise ValueError("RATE_LIMIT requires an OVS meter id")
        if self.requested_action is not PolicyAction.RATE_LIMIT and self.ovs_meter_id is not None:
            raise ValueError("only RATE_LIMIT may carry an OVS meter id")
        if self.requested_action is PolicyAction.ALLOW:
            if any(value is not None for value in ovs_fields) or self.ovs_meter_id is not None or self.expires_at_utc is not None:
                raise ValueError("ALLOW cannot claim a dynamic OVS object")
            if self.barrier_state is not BarrierVerificationState.NOT_REQUIRED:
                raise ValueError("ALLOW has no flow modification and therefore no barrier")
        if self.applied_state is LiveAppliedState.APPLIED:
            if self.error_code is not None or self.probe_state is not ProbeVerificationState.PASSED:
                raise ValueError("an applied action requires a passed probe and no error")
            required_barrier = BarrierVerificationState.NOT_REQUIRED if self.requested_action is PolicyAction.ALLOW else BarrierVerificationState.ACKNOWLEDGED
            if self.barrier_state is not required_barrier:
                raise ValueError("applied action has incomplete barrier state")
            if self.requested_action is not PolicyAction.ALLOW and (self.decision_to_barrier_ms is None or self.barrier_to_probe_ms is None):
                raise ValueError("dynamic applied action requires monotonic barrier/probe durations")
        if self.applied_state in {LiveAppliedState.NOT_APPLIED, LiveAppliedState.FAILED}:
            if self.error_code is None:
                raise ValueError("failed application requires a non-secret error code")
            if self.probe_state is ProbeVerificationState.PASSED:
                raise ValueError("failed application cannot claim a verified probe")
        if self.barrier_state is BarrierVerificationState.ACKNOWLEDGED:
            if self.barrier_requested_at_utc is None or self.barrier_replied_at_utc is None:
                raise ValueError("acknowledged barrier requires request and reply timestamps")
        if self.barrier_requested_at_utc is not None and self.barrier_replied_at_utc is not None and self.barrier_replied_at_utc < self.barrier_requested_at_utc:
            raise ValueError("barrier reply cannot precede request")
        if self.probe_state is ProbeVerificationState.NOT_RUN and self.probe_result is not None:
            raise ValueError("unrun probe cannot claim a result")
        if self.probe_state is not ProbeVerificationState.NOT_RUN and self.probe_result is None:
            raise ValueError("run probe requires a summary")
        if self.revoked != (self.applied_state in {LiveAppliedState.REVOKED, LiveAppliedState.EXPIRED}):
            raise ValueError("revocation flag must match revoked or expired state")
        if self.applied_state in {LiveAppliedState.REVOKED, LiveAppliedState.EXPIRED}:
            if self.rollback_state is not ScopedRollbackState.SUCCEEDED or self.rollback_verified_at_utc is None:
                raise ValueError("revoked or expired action requires successful scoped rollback evidence")
            if self.error_code is not None:
                raise ValueError("successful rollback cannot carry an error")
        if self.rollback_state is ScopedRollbackState.SUCCEEDED and self.rollback_verified_at_utc is None:
            raise ValueError("successful rollback requires its verification time")
        if self.rollback_state is not ScopedRollbackState.SUCCEEDED and self.rollback_verified_at_utc is not None:
            raise ValueError("only a successful rollback carries verification time")
        return self


class PolicyDecisionV1(RuntimeRecordV1):
    """Explainable deterministic action selected from separated evidence."""

    schema_name: Literal["PolicyDecisionV1"] = "PolicyDecisionV1"
    schema_version: Literal[SCHEMA_VERSION_V1] = SCHEMA_VERSION_V1

    flow_record_id: UUID
    threat_verdict_id: UUID
    access_context_verdict_id: UUID
    asset_context_id: UUID
    decided_at_utc: AwareDatetime
    action: PolicyAction
    ttl_seconds: Annotated[int, Field(strict=True, ge=0)]
    scope: PolicyScope
    policy_kind: PolicyKind
    policy_version: NonEmptyString
    deterministic_rule_path: PolicyRulePath
    reason_codes: tuple[PolicyReasonCode, ...]
    action_probability: None = None
    policy_margin: None = None
    fallback_active: bool
    safety_override_active: bool
    decision_latency_ms: Annotated[float, Field(strict=True, ge=0.0)]

    @field_validator("decided_at_utc")
    @classmethod
    def require_decision_time_utc(cls, value: datetime) -> datetime:
        if value.utcoffset() != timedelta(0):
            raise ValueError("timestamps must be timezone-aware UTC")
        return value

    @model_validator(mode="after")
    def require_explainable_deterministic_decision(self) -> "PolicyDecisionV1":
        if not self.reason_codes or len(self.reason_codes) != len(set(self.reason_codes)):
            raise ValueError("policy reason_codes must be non-empty and unique")
        if self.policy_kind is not PolicyKind.DETERMINISTIC:
            raise ValueError("P1 admits only deterministic policy decisions")
        if self.action is PolicyAction.ALLOW and self.ttl_seconds != 0:
            raise ValueError("ALLOW must not create a time-bound enforcement rule")
        if self.action is not PolicyAction.ALLOW and self.ttl_seconds == 0:
            raise ValueError("mitigation actions require a positive TTL")
        expected_reason = PolicyReasonCode[self.deterministic_rule_path.name]
        if self.reason_codes[0] is not expected_reason:
            raise ValueError("first policy reason must identify the deterministic rule path")
        if self.safety_override_active != (self.deterministic_rule_path is PolicyRulePath.MANAGEMENT_CONTROL_SAFETY):
            raise ValueError("safety override state must match the safety rule path")
        return self
