"""P1-W05 versioned deterministic safety policy for replay."""

from __future__ import annotations

from dataclasses import dataclass, field
from uuid import NAMESPACE_URL, uuid5

from blockfire.contracts.context import AccessContextVerdictV1, AssetContextV1, Criticality, RiskLevel
from blockfire.contracts.evidence import ThreatEvidenceState, ThreatVerdictV1
from blockfire.contracts.flow import FlowRecordV1
from blockfire.contracts.policy import (
    PolicyAction,
    PolicyDecisionV1,
    PolicyKind,
    PolicyReasonCode,
    PolicyRulePath,
    PolicyScope,
)


@dataclass(frozen=True, slots=True)
class ForbiddenPath:
    source_zone: str
    destination_zone: str
    service_id: str

    def __post_init__(self) -> None:
        if not self.source_zone or not self.destination_zone or not self.service_id:
            raise ValueError("forbidden path fields must be non-empty")


@dataclass(frozen=True, slots=True)
class DeterministicSafetyPolicyConfig:
    policy_version: str = "deterministic-safety-policy-v1"
    known_attack_threshold: float = 0.8
    anomaly_threshold: float = 0.8
    access_high_risk_threshold: float = 0.7
    mitigation_ttl_seconds: int = 60
    management_ports: frozenset[int] = frozenset({22, 8443})
    forbidden_paths: frozenset[ForbiddenPath] = field(default_factory=frozenset)

    def __post_init__(self) -> None:
        if not self.policy_version or self.mitigation_ttl_seconds < 1:
            raise ValueError("policy version and positive mitigation TTL are required")
        for threshold in (self.known_attack_threshold, self.anomaly_threshold, self.access_high_risk_threshold):
            if not 0.0 <= threshold <= 1.0:
                raise ValueError("policy thresholds must be normalized")
        if any(port < 0 or port > 65535 for port in self.management_ports):
            raise ValueError("management ports must be valid TCP/UDP ports")


class DeterministicSafetyPolicy:
    """Apply the frozen P1 precedence table to separated evidence contracts."""

    def __init__(self, config: DeterministicSafetyPolicyConfig | None = None) -> None:
        self.config = config or DeterministicSafetyPolicyConfig()

    def decide(
        self,
        flow: FlowRecordV1,
        threat: ThreatVerdictV1,
        access: AccessContextVerdictV1,
        asset: AssetContextV1,
    ) -> PolicyDecisionV1:
        self._require_same_correlation(flow, threat, access, asset)
        if flow.responder_port in self.config.management_ports:
            return self._decision(flow, threat, access, asset, PolicyAction.ALLOW, PolicyRulePath.MANAGEMENT_CONTROL_SAFETY, True)
        if self._forbidden(access, asset):
            return self._decision(flow, threat, access, asset, PolicyAction.BLOCK, PolicyRulePath.FORBIDDEN_PATH)
        if threat.evidence_state is ThreatEvidenceState.UNAVAILABLE:
            action = PolicyAction.BLOCK if self._high_impact(asset) and self._cross_zone(access) else PolicyAction.RATE_LIMIT
            return self._decision(flow, threat, access, asset, action, PolicyRulePath.EVIDENCE_UNAVAILABLE, fallback=True)
        assert threat.known_attack_probability is not None
        assert threat.anomaly_score is not None
        assert threat.ood_flag is not None
        if threat.known_attack_probability >= self.config.known_attack_threshold:
            return self._decision(flow, threat, access, asset, PolicyAction.BLOCK, PolicyRulePath.KNOWN_ATTACK_THRESHOLD)
        if threat.ood_flag or threat.anomaly_score >= self.config.anomaly_threshold:
            return self._decision(flow, threat, access, asset, PolicyAction.RATE_LIMIT, PolicyRulePath.OOD_ANOMALY_THRESHOLD)
        if access.access_context_risk >= self.config.access_high_risk_threshold:
            action = PolicyAction.BLOCK if self._high_impact(asset) else PolicyAction.RATE_LIMIT
            return self._decision(flow, threat, access, asset, action, PolicyRulePath.ACCESS_CONTEXT_RISK)
        return self._decision(flow, threat, access, asset, PolicyAction.ALLOW, PolicyRulePath.BASELINE_ALLOW)

    def _decision(
        self,
        flow: FlowRecordV1,
        threat: ThreatVerdictV1,
        access: AccessContextVerdictV1,
        asset: AssetContextV1,
        action: PolicyAction,
        path: PolicyRulePath,
        safety: bool = False,
        fallback: bool = False,
    ) -> PolicyDecisionV1:
        return PolicyDecisionV1(
            record_id=uuid5(NAMESPACE_URL, f"blockfire/p1/decision/{flow.record_id}/{path.value}"),
            correlation_id=flow.correlation_id,
            created_at_utc=flow.emitted_at_utc,
            producer_version=self.config.policy_version,
            flow_record_id=flow.record_id,
            threat_verdict_id=threat.record_id,
            access_context_verdict_id=access.record_id,
            asset_context_id=asset.record_id,
            decided_at_utc=flow.emitted_at_utc,
            action=action,
            ttl_seconds=0 if action is PolicyAction.ALLOW else self.config.mitigation_ttl_seconds,
            scope=PolicyScope.FLOW,
            policy_kind=PolicyKind.DETERMINISTIC,
            policy_version=self.config.policy_version,
            deterministic_rule_path=path,
            reason_codes=(PolicyReasonCode[path.name],),
            fallback_active=fallback,
            safety_override_active=safety,
            decision_latency_ms=0.0,
        )

    def _forbidden(self, access: AccessContextVerdictV1, asset: AssetContextV1) -> bool:
        source = access.network.source_zone.value if access.network.source_zone is not None else "UNKNOWN"
        destination = access.network.destination_zone.value if access.network.destination_zone is not None else "UNKNOWN"
        return ForbiddenPath(source, destination, asset.service_id) in self.config.forbidden_paths

    @staticmethod
    def _high_impact(asset: AssetContextV1) -> bool:
        return asset.criticality in {Criticality.HIGH, Criticality.CRITICAL}

    @staticmethod
    def _cross_zone(access: AccessContextVerdictV1) -> bool:
        return access.network.source_zone is not None and access.network.destination_zone is not None and access.network.source_zone is not access.network.destination_zone

    @staticmethod
    def _require_same_correlation(
        flow: FlowRecordV1,
        threat: ThreatVerdictV1,
        access: AccessContextVerdictV1,
        asset: AssetContextV1,
    ) -> None:
        if any(record.correlation_id != flow.correlation_id for record in (threat, access, asset)):
            raise ValueError("policy inputs must share a correlation_id")
