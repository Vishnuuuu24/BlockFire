"""P1-W05 strict deterministic-policy and replay-enforcement contracts."""

from __future__ import annotations

from datetime import datetime, timedelta
from enum import Enum
from typing import Annotated, Literal
from uuid import UUID

from pydantic import AwareDatetime, Field, field_validator, model_validator

from .common import RuntimeRecordV1, SCHEMA_VERSION_V1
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
