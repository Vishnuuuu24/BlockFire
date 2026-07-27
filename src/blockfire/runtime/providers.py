"""P1-W04 deterministic replay-only threat and access-context providers.

These providers are intentionally transparent test doubles, not trained
detectors or a production identity system.  Their seeded inputs and threshold
rules are part of the replay result and preserve evidence separation at every
module boundary.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from uuid import NAMESPACE_URL, uuid5

from blockfire.contracts.context import (
    AccessContextReasonCode,
    AccessContextVerdictV1,
    BehaviorEvidenceV1,
    CONTEXT_SIGNAL_PRECEDENCE,
    DeviceEvidenceV1,
    DevicePosture,
    EvidenceState,
    IdentityEvidenceV1,
    NetworkContextEvidenceV1,
    REASON_CODE_PRECEDENCE,
    RiskLevel,
    Zone,
)
from blockfire.contracts.evidence import (
    RiskScoreKind,
    ThreatClass,
    ThreatEvidenceState,
    ThreatReasonCode,
    ThreatVerdictV1,
)
from blockfire.contracts.flow import FlowFeaturesV1, FlowRecordV1


_PROVIDER_NAMESPACE = NAMESPACE_URL


def _record_id(kind: str, source: str) -> object:
    """Create stable record IDs for deterministic replay output."""

    return uuid5(_PROVIDER_NAMESPACE, f"blockfire/p1/{kind}/{source}")


def _risk_level(score: float) -> RiskLevel:
    if score >= 0.7:
        return RiskLevel.HIGH
    if score >= 0.3:
        return RiskLevel.ELEVATED
    return RiskLevel.LOW


@dataclass(frozen=True, slots=True)
class DeterministicThreatConfig:
    """Explicit deterministic stub threshold configuration."""

    provider_version: str = "deterministic-threat-stub-v1"
    calibration_version: str = "deterministic-calibration-stub-v1"
    threshold_version: str = "deterministic-threat-thresholds-v1"
    transform_version: str = "identity-feature-transform-v1"
    data_manifest_version: str = "p1-golden-fixtures-v1"
    syn_flood_min_syn_packets: int = 20
    syn_flood_min_forward_packets: int = 20
    syn_flood_max_backward_packets: int = 1
    available: bool = True

    def __post_init__(self) -> None:
        if not all(
            (
                self.provider_version,
                self.calibration_version,
                self.threshold_version,
                self.transform_version,
                self.data_manifest_version,
            )
        ):
            raise ValueError("deterministic threat versions must be non-empty")
        if self.syn_flood_min_syn_packets < 1 or self.syn_flood_min_forward_packets < 1:
            raise ValueError("SYN-flood thresholds must be positive")
        if self.syn_flood_max_backward_packets < 0:
            raise ValueError("SYN-flood reverse-packet threshold cannot be negative")


class DeterministicThreatProvider:
    """A transparent stand-in for P3 threat-model evidence."""

    def __init__(self, config: DeterministicThreatConfig | None = None) -> None:
        self.config = config or DeterministicThreatConfig()

    def evaluate(self, features: FlowFeaturesV1) -> ThreatVerdictV1:
        created_at = features.emitted_at_utc
        record_id = _record_id("threat", str(features.record_id))
        if not self.config.available:
            return ThreatVerdictV1(
                record_id=record_id,
                correlation_id=features.correlation_id,
                created_at_utc=created_at,
                producer_version=self.config.provider_version,
                flow_features_id=features.record_id,
                evidence_state=ThreatEvidenceState.UNAVAILABLE,
                reason_codes=(ThreatReasonCode.EVIDENCE_UNAVAILABLE,),
                evaluation_latency_ms=0.0,
            )

        numeric = features.numeric
        syn_flood = (
            numeric.syn_flag_count >= self.config.syn_flood_min_syn_packets
            and numeric.total_fwd_packets >= self.config.syn_flood_min_forward_packets
            and numeric.total_bwd_packets <= self.config.syn_flood_max_backward_packets
        )
        attack_probability = 0.99 if syn_flood else 0.01
        predicted = ThreatClass.SYN_FLOOD if syn_flood else ThreatClass.BENIGN
        reason = ThreatReasonCode.STUB_SYN_FLOOD_PATTERN if syn_flood else ThreatReasonCode.STUB_BASELINE_BENIGN
        return ThreatVerdictV1(
            record_id=record_id,
            correlation_id=features.correlation_id,
            created_at_utc=created_at,
            producer_version=self.config.provider_version,
            flow_features_id=features.record_id,
            evidence_state=ThreatEvidenceState.OBSERVED,
            known_attack_probability=attack_probability,
            known_class_probabilities={ThreatClass.BENIGN: 1.0 - attack_probability, ThreatClass.SYN_FLOOD: attack_probability},
            predicted_class=predicted,
            anomaly_score=attack_probability,
            anomaly_percentile=attack_probability,
            ood_flag=False,
            risk_score=attack_probability,
            risk_score_kind=RiskScoreKind.DETERMINISTIC_EVIDENCE,
            model_version=self.config.provider_version,
            calibration_version=self.config.calibration_version,
            threshold_version=self.config.threshold_version,
            transform_version=self.config.transform_version,
            data_manifest_version=self.config.data_manifest_version,
            reason_codes=(reason,),
            evaluation_latency_ms=0.0,
        )


@dataclass(frozen=True, slots=True)
class SeededIdentity:
    subject_id: str
    subject_class: str
    confidence: float = 0.95
    observed_at_utc: datetime | None = None
    fresh_for_s: int = 300

    def __post_init__(self) -> None:
        if not self.subject_id or not self.subject_class or not 0.0 <= self.confidence <= 1.0 or self.fresh_for_s < 1:
            raise ValueError("invalid seeded identity binding")


@dataclass(frozen=True, slots=True)
class SeededDevice:
    device_id: str
    device_class: str
    posture: DevicePosture = DevicePosture.HEALTHY
    confidence: float = 0.95
    observed_at_utc: datetime | None = None
    fresh_for_s: int = 900

    def __post_init__(self) -> None:
        if not self.device_id or not self.device_class or not 0.0 <= self.confidence <= 1.0 or self.fresh_for_s < 1:
            raise ValueError("invalid seeded device binding")


@dataclass(frozen=True, slots=True)
class DeterministicAccessContextConfig:
    """Seeded replay inputs; missing bindings remain explicit high-risk evidence."""

    provider_version: str = "deterministic-access-context-stub-v1"
    context_policy_version: str = "deterministic-context-policy-v1"
    normalized_input_version: str = "deterministic-normalized-inputs-v1"
    identity_source_version: str = "seeded-subject-session-registry-v1"
    device_source_version: str = "seeded-device-posture-registry-v1"
    behavior_baseline_version: str = "seeded-behavior-baseline-v1"
    network_source_version: str = "reference-topology-v1"
    identity_by_address: dict[str, SeededIdentity] = field(default_factory=dict)
    device_by_address: dict[str, SeededDevice] = field(default_factory=dict)
    zone_by_address: dict[str, Zone] = field(default_factory=dict)
    behavior_deviation: float | None = None

    def __post_init__(self) -> None:
        if not all(
            (
                self.provider_version,
                self.context_policy_version,
                self.normalized_input_version,
                self.identity_source_version,
                self.device_source_version,
                self.behavior_baseline_version,
                self.network_source_version,
            )
        ):
            raise ValueError("access-context versions must be non-empty")
        if self.behavior_deviation is not None and not 0.0 <= self.behavior_deviation <= 1.0:
            raise ValueError("behavior_deviation must be normalized")


class DeterministicAccessContextProvider:
    """Build explainable simulated context evidence from a declared seed map."""

    def __init__(self, config: DeterministicAccessContextConfig | None = None) -> None:
        self.config = config or DeterministicAccessContextConfig()

    def evaluate(self, flow: FlowRecordV1) -> AccessContextVerdictV1:
        evaluated_at = flow.emitted_at_utc
        identity = self._identity(flow.originator_address, evaluated_at)
        device = self._device(flow.originator_address, evaluated_at)
        behavior = self._behavior(evaluated_at)
        network = self._network(flow.originator_address, flow.responder_address, evaluated_at)
        reasons = self._reason_codes(identity, device, behavior, network)
        risk = max(
            self._identity_risk(identity),
            self._device_risk(device),
            self._behavior_risk(behavior),
            network.network_context_risk,
        )
        return AccessContextVerdictV1(
            record_id=_record_id("access", str(flow.record_id)),
            correlation_id=flow.correlation_id,
            created_at_utc=evaluated_at,
            producer_version=self.config.provider_version,
            evaluated_at_utc=evaluated_at,
            identity=identity,
            device=device,
            behavior=behavior,
            network=network,
            access_context_risk=risk,
            access_context_risk_level=_risk_level(risk),
            normalized_input_version=self.config.normalized_input_version,
            context_policy_version=self.config.context_policy_version,
            source_versions=(
                self.config.identity_source_version,
                self.config.device_source_version,
                self.config.behavior_baseline_version,
                self.config.network_source_version,
            ),
            signal_precedence=CONTEXT_SIGNAL_PRECEDENCE,
            reason_codes=reasons,
            evaluation_latency_ms=0.0,
        )

    def _identity(self, address: str, evaluated_at: datetime) -> IdentityEvidenceV1:
        binding = self.config.identity_by_address.get(address)
        if binding is None:
            return IdentityEvidenceV1(evidence_state=EvidenceState.UNKNOWN, source_version=self.config.identity_source_version)
        observed = binding.observed_at_utc or evaluated_at
        fresh_until = observed + timedelta(seconds=binding.fresh_for_s)
        state = EvidenceState.OBSERVED if fresh_until >= evaluated_at else EvidenceState.STALE
        return IdentityEvidenceV1(
            evidence_state=state,
            subject_id=binding.subject_id,
            subject_class=binding.subject_class,
            confidence=binding.confidence,
            observed_at_utc=observed,
            fresh_until_utc=fresh_until,
            source_version=self.config.identity_source_version,
        )

    def _device(self, address: str, evaluated_at: datetime) -> DeviceEvidenceV1:
        binding = self.config.device_by_address.get(address)
        if binding is None:
            return DeviceEvidenceV1(evidence_state=EvidenceState.UNKNOWN, source_version=self.config.device_source_version)
        observed = binding.observed_at_utc or evaluated_at
        fresh_until = observed + timedelta(seconds=binding.fresh_for_s)
        state = EvidenceState.OBSERVED if fresh_until >= evaluated_at else EvidenceState.STALE
        return DeviceEvidenceV1(
            evidence_state=state,
            device_id=binding.device_id,
            device_class=binding.device_class,
            posture=binding.posture,
            confidence=binding.confidence,
            observed_at_utc=observed,
            fresh_until_utc=fresh_until,
            source_version=self.config.device_source_version,
        )

    def _behavior(self, evaluated_at: datetime) -> BehaviorEvidenceV1:
        if self.config.behavior_deviation is None:
            return BehaviorEvidenceV1(evidence_state=EvidenceState.UNAVAILABLE)
        return BehaviorEvidenceV1(
            evidence_state=EvidenceState.OBSERVED,
            deviation=self.config.behavior_deviation,
            baseline_version=self.config.behavior_baseline_version,
            observed_at_utc=evaluated_at,
            fresh_until_utc=evaluated_at + timedelta(seconds=300),
        )

    def _network(self, source_address: str, destination_address: str, evaluated_at: datetime) -> NetworkContextEvidenceV1:
        source_zone = self.config.zone_by_address.get(source_address)
        destination_zone = self.config.zone_by_address.get(destination_address)
        if source_zone is None or destination_zone is None:
            risk = 0.9
        elif source_zone is destination_zone:
            risk = 0.1
        else:
            risk = 0.44
        return NetworkContextEvidenceV1(
            source_zone=source_zone,
            destination_zone=destination_zone,
            network_context_risk=risk,
            risk_level=_risk_level(risk),
            policy_match=None if source_zone is None or destination_zone is None else True,
            source_version=self.config.network_source_version,
            observed_at_utc=evaluated_at,
            fresh_until_utc=evaluated_at + timedelta(seconds=60),
        )

    @staticmethod
    def _identity_risk(identity: IdentityEvidenceV1) -> float:
        return 0.8 if identity.evidence_state in {EvidenceState.UNKNOWN, EvidenceState.STALE} else 0.0

    @staticmethod
    def _device_risk(device: DeviceEvidenceV1) -> float:
        if device.evidence_state in {EvidenceState.UNKNOWN, EvidenceState.STALE} or device.posture is DevicePosture.UNHEALTHY:
            return 0.8
        return 0.0

    @staticmethod
    def _behavior_risk(behavior: BehaviorEvidenceV1) -> float:
        return 0.4 if behavior.evidence_state is not EvidenceState.OBSERVED else behavior.deviation or 0.0

    @staticmethod
    def _reason_codes(
        identity: IdentityEvidenceV1,
        device: DeviceEvidenceV1,
        behavior: BehaviorEvidenceV1,
        network: NetworkContextEvidenceV1,
    ) -> tuple[AccessContextReasonCode, ...]:
        present: set[AccessContextReasonCode] = set()
        if identity.evidence_state is EvidenceState.UNKNOWN:
            present.add(AccessContextReasonCode.IDENTITY_UNKNOWN)
        if identity.evidence_state is EvidenceState.STALE:
            present.add(AccessContextReasonCode.AUTH_STALE)
        if device.evidence_state is EvidenceState.UNKNOWN:
            present.add(AccessContextReasonCode.DEVICE_UNKNOWN)
        if device.evidence_state is EvidenceState.STALE or device.posture is DevicePosture.UNHEALTHY:
            present.add(AccessContextReasonCode.POSTURE_FAIL)
        if behavior.evidence_state is not EvidenceState.OBSERVED:
            present.add(AccessContextReasonCode.BEHAVIOR_UNAVAILABLE)
        if network.source_zone is None:
            present.add(AccessContextReasonCode.SOURCE_ZONE_UNKNOWN)
        if network.destination_zone is None:
            present.add(AccessContextReasonCode.DESTINATION_ZONE_UNKNOWN)
        if network.source_zone is not None and network.destination_zone is not None and network.source_zone is not network.destination_zone:
            present.add(AccessContextReasonCode.CROSS_ZONE_ACCESS)
        if network.policy_match is False:
            present.add(AccessContextReasonCode.NETWORK_POLICY_MISMATCH)
        return tuple(code for code in REASON_CODE_PRECEDENCE if code in present)
