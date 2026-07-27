"""Typed, fail-closed configuration for the deterministic replay slice."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from hashlib import sha256
import json


@dataclass(frozen=True, slots=True)
class ReplayConfig:
    """Configuration whose values are part of the extractor compatibility key."""

    capture_id: str = "golden-replay-v1"
    scenario_id: str | None = "S-REPLAY-GOLDEN"
    producer_version: str = "blockfire-p1-replay-v1"
    extractor_version: str = "blockfire-flow-features-v1"
    emission_period_s: float = 1.0
    rolling_horizon_s: float = 5.0
    idle_gap_threshold_s: float = 1.0
    flow_idle_timeout_s: float = 60.0
    max_queue_items: int = 32
    replay_only: bool = True

    def __post_init__(self) -> None:
        if not self.capture_id or not self.producer_version or not self.extractor_version:
            raise ValueError("capture_id, producer_version, and extractor_version are required")
        if self.emission_period_s <= 0 or self.rolling_horizon_s <= 0:
            raise ValueError("emission_period_s and rolling_horizon_s must be positive")
        if self.rolling_horizon_s < self.emission_period_s:
            raise ValueError("rolling_horizon_s must be at least one emission period")
        if self.idle_gap_threshold_s < 0 or self.flow_idle_timeout_s <= 0:
            raise ValueError("idle_gap_threshold_s must be non-negative and idle timeout positive")
        if self.max_queue_items < 1:
            raise ValueError("max_queue_items must be at least one")
        if not self.replay_only:
            raise ValueError("P1 replay runtime refuses non-replay mode")

    def extractor_config_payload(self) -> dict[str, float | str]:
        """The model-compatibility payload owned by ``FeatureExtractor``.

        Flow idle expiry affects assembler identity/lifecycle, but it is not a
        numeric-feature extractor parameter and therefore must not silently
        change ``FlowFeaturesV1.extractor_config_hash``.
        """
        return {
            "emission_period_s": self.emission_period_s,
            "rolling_horizon_s": self.rolling_horizon_s,
            "idle_gap_threshold_s": self.idle_gap_threshold_s,
            "extractor_version": self.extractor_version,
        }

    @property
    def extractor_config_hash(self) -> str:
        encoded = json.dumps(
            self.extractor_config_payload(), sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("utf-8")
        return sha256(encoded).hexdigest()

    def as_dict(self) -> dict[str, object]:
        return asdict(self)
