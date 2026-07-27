"""Bounded, correlation-preserving deterministic replay orchestration."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta
from queue import Empty, Full, Queue
from typing import Iterable
from uuid import NAMESPACE_URL, uuid5

from blockfire.audit import AuditVerifier, AuditWriter, VerificationState
from blockfire.contracts.context import AssetContextV1
from blockfire.contracts.flow import FlowFeaturesV1, FlowRecordV1
from blockfire.contracts.policy import EnforcementResultV1, PolicyDecisionV1
from blockfire.contracts.evidence import ThreatVerdictV1
from blockfire.flow import FeatureExtractor, FeatureExtractorConfig, FlowAssembler, FlowAssemblerConfig, Packet

from .config import ReplayConfig
from .enforcement import NullEnforcer
from .policy import DeterministicSafetyPolicy
from .providers import DeterministicAccessContextProvider, DeterministicThreatProvider


class ReplayQueueSaturatedError(RuntimeError):
    """A replay loses no evidence silently when its bounded queue fills."""


@dataclass(frozen=True, slots=True)
class ReplayQueueState:
    capacity: int
    maximum_depth: int
    dropped_items: int
    degraded: bool


@dataclass(frozen=True, slots=True)
class ReplayRunResult:
    flow_records: tuple[FlowRecordV1, ...]
    feature_records: tuple[FlowFeaturesV1, ...]
    threat_verdicts: tuple[ThreatVerdictV1, ...]
    access_verdicts: tuple[object, ...]
    decisions: tuple[PolicyDecisionV1, ...]
    enforcement_results: tuple[EnforcementResultV1, ...]
    audit_state: VerificationState
    audit_event_count: int
    queue_state: ReplayQueueState

    def summary(self) -> dict[str, object]:
        return {
            "outcome": "PASSED" if self.audit_state is VerificationState.VALID and not self.queue_state.degraded else "FAILED",
            "flow_record_count": len(self.flow_records),
            "feature_record_count": len(self.feature_records),
            "threat_verdict_count": len(self.threat_verdicts),
            "access_verdict_count": len(self.access_verdicts),
            "decision_count": len(self.decisions),
            "enforcement_result_count": len(self.enforcement_results),
            "audit": {"state": self.audit_state.value, "event_count": self.audit_event_count},
            "queue": {
                "capacity": self.queue_state.capacity,
                "maximum_depth": self.queue_state.maximum_depth,
                "dropped_items": self.queue_state.dropped_items,
                "degraded": self.queue_state.degraded,
            },
            "actions": [decision.action.value for decision in self.decisions],
            "rule_paths": [decision.deterministic_rule_path.value for decision in self.decisions],
            "enforcement_backends": [result.backend.value for result in self.enforcement_results],
        }


class ReplayOrchestrator:
    """P1's offline path from packet fixtures to audited NullEnforcer results."""

    def __init__(
        self,
        config: ReplayConfig,
        asset_template: AssetContextV1,
        threat_provider: DeterministicThreatProvider,
        context_provider: DeterministicAccessContextProvider,
        policy: DeterministicSafetyPolicy,
        enforcer: NullEnforcer,
        audit_writer: AuditWriter,
    ) -> None:
        self.config = config
        self.asset_template = asset_template
        self.threat_provider = threat_provider
        self.context_provider = context_provider
        self.policy = policy
        self.enforcer = enforcer
        self.audit_writer = audit_writer

    def replay(self, packets: Iterable[Packet]) -> ReplayRunResult:
        ordered = tuple(packets)
        if not ordered:
            raise ValueError("replay input must contain at least one packet")
        if any(right.captured_at_utc < left.captured_at_utc for left, right in zip(ordered, ordered[1:])):
            raise ValueError("replay packets must be ordered by capture time")

        assembler = FlowAssembler(
            FlowAssemblerConfig(
                capture_id=self.config.capture_id,
                scenario_id=self.config.scenario_id,
                producer_version=self.config.producer_version,
                emission_period_s=self.config.emission_period_s,
                rolling_horizon_s=self.config.rolling_horizon_s,
                flow_idle_timeout_s=self.config.flow_idle_timeout_s,
                t0_utc=ordered[0].captured_at_utc,
            )
        )
        extractor = FeatureExtractor(
            FeatureExtractorConfig(
                extractor_version=self.config.extractor_version,
                emission_period_s=self.config.emission_period_s,
                rolling_horizon_s=self.config.rolling_horizon_s,
                idle_gap_threshold_s=self.config.idle_gap_threshold_s,
            )
        )
        queue: Queue[object] = Queue(maxsize=self.config.max_queue_items)
        maximum_depth = 0
        dropped_items = 0
        result_parts: list[tuple[FlowRecordV1, FlowFeaturesV1, ThreatVerdictV1, object, PolicyDecisionV1, EnforcementResultV1]] = []

        def enqueue(snapshots: Iterable[object]) -> None:
            nonlocal maximum_depth, dropped_items
            for snapshot in snapshots:
                try:
                    queue.put_nowait(snapshot)
                except Full as exc:
                    dropped_items += 1
                    raise ReplayQueueSaturatedError(
                        f"replay queue saturated at capacity {self.config.max_queue_items}; no snapshot was silently dropped"
                    ) from exc
                maximum_depth = max(maximum_depth, queue.qsize())

        def drain() -> None:
            while True:
                try:
                    snapshot = queue.get_nowait()
                except Empty:
                    return
                result_parts.append(self._process_snapshot(snapshot, extractor))

        for packet in ordered:
            assembler.ingest(packet)
            enqueue(assembler.seal_until(packet.captured_at_utc))
            drain()
        enqueue(assembler.seal_until(ordered[-1].captured_at_utc + timedelta(seconds=self.config.emission_period_s)))
        drain()

        verification = AuditVerifier().verify(self.audit_writer.events)
        flows, features, threats, accesses, decisions, enforcements = (tuple(values) for values in zip(*result_parts))
        return ReplayRunResult(
            flow_records=flows,
            feature_records=features,
            threat_verdicts=threats,
            access_verdicts=accesses,
            decisions=decisions,
            enforcement_results=enforcements,
            audit_state=verification.state,
            audit_event_count=len(self.audit_writer.events),
            queue_state=ReplayQueueState(self.config.max_queue_items, maximum_depth, dropped_items, dropped_items > 0),
        )

    def _process_snapshot(self, snapshot: object, extractor: FeatureExtractor) -> tuple[FlowRecordV1, FlowFeaturesV1, ThreatVerdictV1, object, PolicyDecisionV1, EnforcementResultV1]:
        # The assembler is the only producer feeding this bounded queue.  The
        # narrow runtime type check makes accidental untyped cross-module input
        # fail before it reaches evidence or policy.
        from blockfire.flow import AssembledSnapshot

        if not isinstance(snapshot, AssembledSnapshot):
            raise TypeError("replay queue accepts only AssembledSnapshot")
        flow = snapshot.record
        features = extractor.extract(snapshot)
        threat = self.threat_provider.evaluate(features)
        access = self.context_provider.evaluate(flow)
        asset = self.asset_template.model_copy(
            update={
                "record_id": uuid5(NAMESPACE_URL, f"blockfire/p1/asset/{flow.record_id}"),
                "correlation_id": flow.correlation_id,
                "created_at_utc": flow.emitted_at_utc,
            }
        )
        decision = self.policy.decide(flow, threat, access, asset)
        enforcement = self.enforcer.apply(decision)
        for event_type, record in (
            ("FLOW_SNAPSHOT", flow),
            ("FLOW_FEATURES", features),
            ("THREAT_VERDICT", threat),
            ("ACCESS_CONTEXT_VERDICT", access),
            ("POLICY_DECISION", decision),
            ("ENFORCEMENT_RESULT", enforcement),
        ):
            self.audit_writer.append(event_type, {"record": record.model_dump(mode="json")})
        return flow, features, threat, access, decision, enforcement
