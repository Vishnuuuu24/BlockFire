"""P0-W05 strict access-context and asset-context contracts.

These records preserve inputs to the Zero Trust policy boundary without making
or scoring a policy decision.  In particular, resource impact stays in
``AssetContextV1`` and cannot enter ``AccessContextVerdictV1`` as trust.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from enum import Enum
from typing import Annotated, Literal

from pydantic import AwareDatetime, Field, field_validator, model_validator

from .common import RuntimeRecordV1, SCHEMA_VERSION_V1, StrictContractModel


NormalizedScore = Annotated[float, Field(strict=True, ge=0.0, le=1.0)]
NonEmptyString = Annotated[str, Field(min_length=1)]
PositiveSeconds = Annotated[int, Field(strict=True, ge=1)]


class ContextSignal(str, Enum):
    IDENTITY = "identity"
    DEVICE = "device"
    BEHAVIOR = "behavior"
    NETWORK = "network"


class EvidenceState(str, Enum):
    OBSERVED = "OBSERVED"
    UNKNOWN = "UNKNOWN"
    UNAVAILABLE = "UNAVAILABLE"
    STALE = "STALE"


class DevicePosture(str, Enum):
    HEALTHY = "HEALTHY"
    UNHEALTHY = "UNHEALTHY"
    UNKNOWN = "UNKNOWN"


class RiskLevel(str, Enum):
    LOW = "LOW"
    ELEVATED = "ELEVATED"
    HIGH = "HIGH"


class Zone(str, Enum):
    DMZ = "DMZ"
    CORP = "CORP"
    OPS = "OPS"
    EXT = "EXT"


class Criticality(str, Enum):
    LOW = "LOW"
    MODERATE = "MODERATE"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class AccessContextReasonCode(str, Enum):
    IDENTITY_UNKNOWN = "IDENTITY_UNKNOWN"
    AUTH_STALE = "AUTH_STALE"
    DEVICE_UNKNOWN = "DEVICE_UNKNOWN"
    POSTURE_FAIL = "POSTURE_FAIL"
    BEHAVIOR_UNAVAILABLE = "BEHAVIOR_UNAVAILABLE"
    BEHAVIOR_DEVIATION = "BEHAVIOR_DEVIATION"
    SOURCE_ZONE_UNKNOWN = "SOURCE_ZONE_UNKNOWN"
    DESTINATION_ZONE_UNKNOWN = "DESTINATION_ZONE_UNKNOWN"
    CROSS_ZONE_ACCESS = "CROSS_ZONE_ACCESS"
    NETWORK_POLICY_MISMATCH = "NETWORK_POLICY_MISMATCH"


CONTEXT_SIGNAL_PRECEDENCE: tuple[ContextSignal, ...] = (
    ContextSignal.IDENTITY,
    ContextSignal.DEVICE,
    ContextSignal.BEHAVIOR,
    ContextSignal.NETWORK,
)
REASON_CODE_PRECEDENCE: tuple[AccessContextReasonCode, ...] = tuple(AccessContextReasonCode)
_REASON_CODE_INDEX = {reason: index for index, reason in enumerate(REASON_CODE_PRECEDENCE)}


def _require_utc(value: datetime) -> datetime:
    if value.utcoffset() != timedelta(0):
        raise ValueError("timestamps must be timezone-aware UTC")
    return value


class FreshnessPolicyV1(StrictContractModel):
    """Named freshness durations; their values are configuration, not risk scores."""

    identity_max_age_s: PositiveSeconds
    device_max_age_s: PositiveSeconds
    behavior_max_age_s: PositiveSeconds
    network_max_age_s: PositiveSeconds


class ContextPolicyManifestV1(StrictContractModel):
    """P0 fixture-level contract for context freshness and diagnostic ordering."""

    manifest_name: Literal["ContextPolicyManifestV1"] = "ContextPolicyManifestV1"
    manifest_version: Literal[SCHEMA_VERSION_V1] = SCHEMA_VERSION_V1
    context_policy_version: NonEmptyString
    freshness: FreshnessPolicyV1
    signal_precedence: tuple[ContextSignal, ...]
    reason_code_precedence: tuple[AccessContextReasonCode, ...]
    simulated_sources: tuple[ContextSignal, ...]

    @model_validator(mode="after")
    def require_frozen_precedence(self) -> "ContextPolicyManifestV1":
        if self.signal_precedence != CONTEXT_SIGNAL_PRECEDENCE:
            raise ValueError("signal_precedence differs from the frozen context contract")
        if self.reason_code_precedence != REASON_CODE_PRECEDENCE:
            raise ValueError("reason_code_precedence differs from the frozen context contract")
        if set(self.simulated_sources) != {ContextSignal.IDENTITY, ContextSignal.DEVICE}:
            raise ValueError("only seeded identity and device sources may be marked simulated")
        return self


class IdentityEvidenceV1(StrictContractModel):
    evidence_state: EvidenceState
    subject_id: NonEmptyString | None = None
    subject_class: NonEmptyString | None = None
    confidence: NormalizedScore | None = None
    observed_at_utc: AwareDatetime | None = None
    fresh_until_utc: AwareDatetime | None = None
    source_version: NonEmptyString

    @field_validator("observed_at_utc", "fresh_until_utc")
    @classmethod
    def require_utc(cls, value: datetime | None) -> datetime | None:
        return None if value is None else _require_utc(value)

    @model_validator(mode="after")
    def require_state_consistent_fields(self) -> "IdentityEvidenceV1":
        detailed_fields = (self.subject_id, self.subject_class, self.confidence, self.observed_at_utc, self.fresh_until_utc)
        if self.evidence_state in {EvidenceState.OBSERVED, EvidenceState.STALE}:
            if any(value is None for value in detailed_fields):
                raise ValueError("observed or stale identity evidence requires identity, confidence, and freshness fields")
            if self.fresh_until_utc < self.observed_at_utc:  # type: ignore[operator]
                raise ValueError("identity fresh_until_utc cannot precede observed_at_utc")
        elif any(value is not None for value in detailed_fields):
            raise ValueError("unknown or unavailable identity evidence cannot claim identity detail")
        return self


class DeviceEvidenceV1(StrictContractModel):
    evidence_state: EvidenceState
    device_id: NonEmptyString | None = None
    device_class: NonEmptyString | None = None
    posture: DevicePosture | None = None
    confidence: NormalizedScore | None = None
    observed_at_utc: AwareDatetime | None = None
    fresh_until_utc: AwareDatetime | None = None
    source_version: NonEmptyString

    @field_validator("observed_at_utc", "fresh_until_utc")
    @classmethod
    def require_utc(cls, value: datetime | None) -> datetime | None:
        return None if value is None else _require_utc(value)

    @model_validator(mode="after")
    def require_state_consistent_fields(self) -> "DeviceEvidenceV1":
        detailed_fields = (self.device_id, self.device_class, self.posture, self.confidence, self.observed_at_utc, self.fresh_until_utc)
        if self.evidence_state in {EvidenceState.OBSERVED, EvidenceState.STALE}:
            if any(value is None for value in detailed_fields):
                raise ValueError("observed or stale device evidence requires posture, confidence, and freshness fields")
            if self.fresh_until_utc < self.observed_at_utc:  # type: ignore[operator]
                raise ValueError("device fresh_until_utc cannot precede observed_at_utc")
        elif any(value is not None for value in detailed_fields):
            raise ValueError("unknown or unavailable device evidence cannot claim device detail")
        return self


class BehaviorEvidenceV1(StrictContractModel):
    evidence_state: EvidenceState
    deviation: NormalizedScore | None = None
    baseline_version: NonEmptyString | None = None
    observed_at_utc: AwareDatetime | None = None
    fresh_until_utc: AwareDatetime | None = None

    @field_validator("observed_at_utc", "fresh_until_utc")
    @classmethod
    def require_utc(cls, value: datetime | None) -> datetime | None:
        return None if value is None else _require_utc(value)

    @model_validator(mode="after")
    def require_state_consistent_fields(self) -> "BehaviorEvidenceV1":
        detailed_fields = (self.deviation, self.baseline_version, self.observed_at_utc, self.fresh_until_utc)
        if self.evidence_state in {EvidenceState.OBSERVED, EvidenceState.STALE}:
            if any(value is None for value in detailed_fields):
                raise ValueError("observed or stale behavior evidence requires deviation, baseline, and freshness fields")
            if self.fresh_until_utc < self.observed_at_utc:  # type: ignore[operator]
                raise ValueError("behavior fresh_until_utc cannot precede observed_at_utc")
        elif any(value is not None for value in detailed_fields):
            raise ValueError("unavailable behavior evidence cannot claim a deviation")
        return self


class NetworkContextEvidenceV1(StrictContractModel):
    source_zone: Zone | None = None
    destination_zone: Zone | None = None
    network_context_risk: NormalizedScore
    risk_level: RiskLevel
    policy_match: bool | None = None
    source_version: NonEmptyString
    observed_at_utc: AwareDatetime | None = None
    fresh_until_utc: AwareDatetime | None = None

    @field_validator("observed_at_utc", "fresh_until_utc")
    @classmethod
    def require_utc(cls, value: datetime | None) -> datetime | None:
        return None if value is None else _require_utc(value)

    @model_validator(mode="after")
    def require_network_fields(self) -> "NetworkContextEvidenceV1":
        if self.observed_at_utc is None or self.fresh_until_utc is None:
            raise ValueError("network context requires freshness fields")
        if self.fresh_until_utc < self.observed_at_utc:
            raise ValueError("network fresh_until_utc cannot precede observed_at_utc")
        if (self.source_zone is None or self.destination_zone is None) and self.risk_level is not RiskLevel.HIGH:
            raise ValueError("missing network zone must preserve a HIGH risk level")
        return self


class AccessContextVerdictV1(RuntimeRecordV1):
    """Context evidence only; it intentionally has no asset impact field."""

    schema_name: Literal["AccessContextVerdictV1"] = "AccessContextVerdictV1"
    schema_version: Literal[SCHEMA_VERSION_V1] = SCHEMA_VERSION_V1

    evaluated_at_utc: AwareDatetime
    identity: IdentityEvidenceV1
    device: DeviceEvidenceV1
    behavior: BehaviorEvidenceV1
    network: NetworkContextEvidenceV1
    access_context_risk: NormalizedScore
    access_context_risk_level: RiskLevel
    normalized_input_version: NonEmptyString
    context_policy_version: NonEmptyString
    source_versions: tuple[NonEmptyString, ...]
    signal_precedence: tuple[ContextSignal, ...]
    reason_codes: tuple[AccessContextReasonCode, ...]
    evaluation_latency_ms: Annotated[float, Field(strict=True, ge=0.0)]

    @field_validator("evaluated_at_utc")
    @classmethod
    def require_evaluated_at_utc(cls, value: datetime) -> datetime:
        return _require_utc(value)

    @model_validator(mode="after")
    def preserve_evidence_and_diagnostic_order(self) -> "AccessContextVerdictV1":
        if self.signal_precedence != CONTEXT_SIGNAL_PRECEDENCE:
            raise ValueError("signal_precedence differs from the frozen context contract")
        if len(self.source_versions) != len(set(self.source_versions)):
            raise ValueError("source_versions must be unique")
        if len(self.reason_codes) != len(set(self.reason_codes)):
            raise ValueError("reason_codes must be unique")
        if list(self.reason_codes) != sorted(self.reason_codes, key=_REASON_CODE_INDEX.__getitem__):
            raise ValueError("reason_codes must preserve frozen diagnostic precedence")

        self._require_freshness_state(self.identity, "identity")
        self._require_freshness_state(self.device, "device")
        self._require_freshness_state(self.behavior, "behavior")
        if self.network.fresh_until_utc < self.evaluated_at_utc:  # type: ignore[operator]
            raise ValueError("network context is stale at evaluated_at_utc")

        reasons = set(self.reason_codes)
        self._require_reason(self.identity.evidence_state is EvidenceState.UNKNOWN, AccessContextReasonCode.IDENTITY_UNKNOWN, reasons)
        self._require_reason(self.identity.evidence_state is EvidenceState.STALE, AccessContextReasonCode.AUTH_STALE, reasons)
        self._require_reason(self.device.evidence_state is EvidenceState.UNKNOWN, AccessContextReasonCode.DEVICE_UNKNOWN, reasons)
        self._require_reason(self.device.evidence_state is EvidenceState.STALE or self.device.posture is DevicePosture.UNHEALTHY, AccessContextReasonCode.POSTURE_FAIL, reasons)
        self._require_reason(self.behavior.evidence_state in {EvidenceState.UNKNOWN, EvidenceState.UNAVAILABLE, EvidenceState.STALE}, AccessContextReasonCode.BEHAVIOR_UNAVAILABLE, reasons)
        self._require_reason(self.network.source_zone is None, AccessContextReasonCode.SOURCE_ZONE_UNKNOWN, reasons)
        self._require_reason(self.network.destination_zone is None, AccessContextReasonCode.DESTINATION_ZONE_UNKNOWN, reasons)
        self._require_reason(
            self.network.source_zone is not None and self.network.destination_zone is not None and self.network.source_zone is not self.network.destination_zone,
            AccessContextReasonCode.CROSS_ZONE_ACCESS,
            reasons,
        )
        self._require_reason(self.network.policy_match is False, AccessContextReasonCode.NETWORK_POLICY_MISMATCH, reasons)
        return self

    def _require_freshness_state(self, evidence: IdentityEvidenceV1 | DeviceEvidenceV1 | BehaviorEvidenceV1, label: str) -> None:
        if evidence.evidence_state is EvidenceState.OBSERVED and evidence.fresh_until_utc < self.evaluated_at_utc:  # type: ignore[operator]
            raise ValueError(f"{label} evidence must be STALE when its freshness expires before evaluation")
        if evidence.evidence_state is EvidenceState.STALE and evidence.fresh_until_utc >= self.evaluated_at_utc:  # type: ignore[operator]
            raise ValueError(f"{label} evidence cannot be STALE before its freshness expires")

    @staticmethod
    def _require_reason(required: bool, reason: AccessContextReasonCode, actual: set[AccessContextReasonCode]) -> None:
        if required and reason not in actual:
            raise ValueError(f"{reason.value} is required by the stated evidence")


class AssetContextV1(RuntimeRecordV1):
    """Resource impact and authorization classes, deliberately separate from trust."""

    schema_name: Literal["AssetContextV1"] = "AssetContextV1"
    schema_version: Literal[SCHEMA_VERSION_V1] = SCHEMA_VERSION_V1

    asset_id: NonEmptyString
    service_id: NonEmptyString
    host_id: NonEmptyString
    zone: Zone
    criticality: Criticality
    confidentiality_sensitivity: Criticality
    integrity_sensitivity: Criticality
    availability_sensitivity: Criticality
    allowed_subject_classes: tuple[NonEmptyString, ...]
    allowed_device_classes: tuple[NonEmptyString, ...]
    registry_version: NonEmptyString

    @model_validator(mode="after")
    def require_authorization_classes(self) -> "AssetContextV1":
        if not self.allowed_subject_classes or not self.allowed_device_classes:
            raise ValueError("asset context requires non-empty subject and device class allowlists")
        if len(self.allowed_subject_classes) != len(set(self.allowed_subject_classes)):
            raise ValueError("allowed_subject_classes must be unique")
        if len(self.allowed_device_classes) != len(set(self.allowed_device_classes)):
            raise ValueError("allowed_device_classes must be unique")
        return self
