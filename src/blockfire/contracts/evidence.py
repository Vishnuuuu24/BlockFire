"""P1-W04 strict threat-evidence contract.

Threat evidence is deliberately distinct from access-context and asset-impact
evidence.  An unavailable provider records that condition explicitly instead
of emitting a deceptively low score.
"""

from __future__ import annotations

from enum import Enum
from typing import Annotated, Literal
from uuid import UUID

from pydantic import Field, model_validator

from .common import RuntimeRecordV1, SCHEMA_VERSION_V1
from .context import NonEmptyString, NormalizedScore


class ThreatEvidenceState(str, Enum):
    OBSERVED = "OBSERVED"
    UNAVAILABLE = "UNAVAILABLE"


class ThreatClass(str, Enum):
    BENIGN = "BENIGN"
    SYN_FLOOD = "SYN_FLOOD"
    UNKNOWN = "UNKNOWN"


class RiskScoreKind(str, Enum):
    DETERMINISTIC_EVIDENCE = "DETERMINISTIC_EVIDENCE"


class ThreatReasonCode(str, Enum):
    STUB_BASELINE_BENIGN = "STUB_BASELINE_BENIGN"
    STUB_SYN_FLOOD_PATTERN = "STUB_SYN_FLOOD_PATTERN"
    STUB_OOD_PATTERN = "STUB_OOD_PATTERN"
    EVIDENCE_UNAVAILABLE = "EVIDENCE_UNAVAILABLE"


class ThreatVerdictV1(RuntimeRecordV1):
    """Versioned traffic-only evidence for a single feature record."""

    schema_name: Literal["ThreatVerdictV1"] = "ThreatVerdictV1"
    schema_version: Literal[SCHEMA_VERSION_V1] = SCHEMA_VERSION_V1

    flow_features_id: UUID
    evidence_state: ThreatEvidenceState
    known_attack_probability: NormalizedScore | None = None
    known_class_probabilities: dict[ThreatClass, NormalizedScore] | None = None
    predicted_class: ThreatClass | None = None
    anomaly_score: NormalizedScore | None = None
    anomaly_percentile: NormalizedScore | None = None
    ood_flag: bool | None = None
    risk_score: NormalizedScore | None = None
    risk_score_kind: RiskScoreKind | None = None
    model_version: NonEmptyString | None = None
    calibration_version: NonEmptyString | None = None
    threshold_version: NonEmptyString | None = None
    transform_version: NonEmptyString | None = None
    data_manifest_version: NonEmptyString | None = None
    reason_codes: tuple[ThreatReasonCode, ...]
    evaluation_latency_ms: Annotated[float, Field(strict=True, ge=0.0)]

    @model_validator(mode="after")
    def require_state_consistent_evidence(self) -> "ThreatVerdictV1":
        scores = (
            self.known_attack_probability,
            self.known_class_probabilities,
            self.predicted_class,
            self.anomaly_score,
            self.anomaly_percentile,
            self.ood_flag,
            self.risk_score,
            self.risk_score_kind,
            self.model_version,
            self.calibration_version,
            self.threshold_version,
            self.transform_version,
            self.data_manifest_version,
        )
        reasons = set(self.reason_codes)
        if not self.reason_codes or len(self.reason_codes) != len(reasons):
            raise ValueError("threat reason_codes must be non-empty and unique")
        if self.evidence_state is ThreatEvidenceState.UNAVAILABLE:
            if any(value is not None for value in scores):
                raise ValueError("unavailable threat evidence cannot claim scores or model metadata")
            if reasons != {ThreatReasonCode.EVIDENCE_UNAVAILABLE}:
                raise ValueError("unavailable threat evidence requires only EVIDENCE_UNAVAILABLE")
            return self

        if any(value is None for value in scores):
            raise ValueError("observed threat evidence requires scores and version metadata")
        assert self.known_class_probabilities is not None
        assert self.known_attack_probability is not None
        assert self.predicted_class is not None
        assert self.ood_flag is not None
        if set(self.known_class_probabilities) != {ThreatClass.BENIGN, ThreatClass.SYN_FLOOD}:
            raise ValueError("stub class probabilities require BENIGN and SYN_FLOOD keys")
        probability_sum = sum(self.known_class_probabilities.values())
        if abs(probability_sum - 1.0) > 1e-9:
            raise ValueError("known class probabilities must sum to one")
        if abs(self.known_attack_probability - self.known_class_probabilities[ThreatClass.SYN_FLOOD]) > 1e-9:
            raise ValueError("known_attack_probability must equal SYN_FLOOD probability")
        if self.predicted_class is ThreatClass.UNKNOWN and not self.ood_flag:
            raise ValueError("UNKNOWN requires explicit OOD evidence")
        if ThreatReasonCode.EVIDENCE_UNAVAILABLE in reasons:
            raise ValueError("observed threat evidence cannot include EVIDENCE_UNAVAILABLE")
        return self
