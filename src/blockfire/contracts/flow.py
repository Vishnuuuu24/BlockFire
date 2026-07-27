"""P0-W04 strict flow and feature contracts.

The types, feature ordering, units, nullability, and validity-flag behaviour in
this module are the executable form of DATA_SPEC.md and ADR-002/ADR-003.  They
are contract-only: packet assembly and feature extraction remain P1 work.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from enum import Enum
from ipaddress import ip_address
from typing import Annotated, Any, Literal
from uuid import UUID

from pydantic import AwareDatetime, Field, field_validator, model_validator

from .common import RuntimeRecordV1, SCHEMA_VERSION_V1, StrictContractModel, semantic_hash


UINT32_MAX = 2**32 - 1
UINT64_MAX = 2**64 - 1

UInt32 = Annotated[int, Field(strict=True, ge=0, le=UINT32_MAX)]
UInt64 = Annotated[int, Field(strict=True, ge=0, le=UINT64_MAX)]
NonNegativeFloat = Annotated[float, Field(strict=True, ge=0.0)]
Port = Annotated[int, Field(strict=True, ge=0, le=65535)]


class Protocol(str, Enum):
    TCP = "tcp"
    UDP = "udp"
    ICMP = "icmp"
    OTHER = "other"


class ServicePortBucket(str, Enum):
    WELL_KNOWN = "well_known"
    REGISTERED = "registered"
    DYNAMIC = "dynamic"
    NONE = "none"


class CaptureCompleteness(str, Enum):
    COMPLETE = "COMPLETE"
    INCOMPLETE = "INCOMPLETE"
    UNKNOWN = "UNKNOWN"


class CapturePlacement(str, Enum):
    LIVE = "live"
    REPLAY = "replay"
    OFFLINE = "offline"


class PacketSummaryV1(StrictContractModel):
    """Direction-specific packet summary; counts are not model features."""

    packet_count: UInt64
    byte_count: UInt64


class FlowValidityV1(StrictContractModel):
    """Observable capture and assembly evidence, never inferred completeness."""

    direction_inferred: bool
    capture_drop_observed: bool
    pcap_truncated: bool
    tcp_syn_start_observed: bool
    termination_observed: bool


class FlowRecordV1(RuntimeRecordV1):
    """Packet-to-flow truth for one immutable rolling-snapshot emission."""

    schema_name: Literal["FlowRecordV1"] = "FlowRecordV1"
    schema_version: Literal[SCHEMA_VERSION_V1] = SCHEMA_VERSION_V1

    capture_id: str = Field(min_length=1)
    scenario_id: str | None = None
    window_id: str = Field(min_length=1)
    conversation_key_id: str = Field(min_length=1)
    flow_instance_seq: Annotated[int, Field(strict=True, ge=1, le=UINT64_MAX)]
    flow_instance_id: str = Field(min_length=1)
    snapshot_id: str = Field(min_length=1)

    originator_address: str = Field(min_length=1)
    originator_port: Port | None
    responder_address: str = Field(min_length=1)
    responder_port: Port | None
    protocol: Protocol

    first_packet_at_utc: AwareDatetime
    last_packet_at_utc: AwareDatetime
    window_start_at_utc: AwareDatetime
    window_end_at_utc: AwareDatetime
    emitted_at_utc: AwareDatetime
    forward: PacketSummaryV1
    backward: PacketSummaryV1
    capture_completeness: CaptureCompleteness
    validity: FlowValidityV1
    capture_placement: CapturePlacement

    @field_validator("originator_address", "responder_address")
    @classmethod
    def require_ip_address(cls, value: str) -> str:
        try:
            return str(ip_address(value))
        except ValueError as exc:
            raise ValueError("must be an IPv4 or IPv6 address") from exc

    @field_validator(
        "first_packet_at_utc",
        "last_packet_at_utc",
        "window_start_at_utc",
        "window_end_at_utc",
        "emitted_at_utc",
    )
    @classmethod
    def require_flow_times_utc(cls, value: datetime) -> datetime:
        if value.utcoffset() != timedelta(0):
            raise ValueError("timestamps must be timezone-aware UTC")
        return value

    @model_validator(mode="after")
    def check_snapshot_semantics(self) -> "FlowRecordV1":
        if self.protocol in {Protocol.TCP, Protocol.UDP}:
            if self.originator_port is None or self.responder_port is None:
                raise ValueError("TCP and UDP records require both ports")
        elif self.originator_port is not None or self.responder_port is not None:
            raise ValueError("ICMP and other records require null ports")
        if self.first_packet_at_utc > self.last_packet_at_utc:
            raise ValueError("first_packet_at_utc must not follow last_packet_at_utc")
        if self.window_start_at_utc >= self.window_end_at_utc:
            raise ValueError("window start must precede window end")
        if self.emitted_at_utc < self.window_end_at_utc:
            raise ValueError("emission cannot precede its sealed window")
        return self


class FlowNumericFeaturesV1(StrictContractModel):
    """The exact ordered 30 persistent float64/uint feature fields."""

    flow_duration_s: NonNegativeFloat = Field(json_schema_extra={"unit": "seconds", "dtype": "float64"})
    total_fwd_packets: UInt64 = Field(json_schema_extra={"unit": "packets", "dtype": "uint64"})
    total_bwd_packets: UInt64 = Field(json_schema_extra={"unit": "packets", "dtype": "uint64"})
    total_fwd_bytes: UInt64 = Field(json_schema_extra={"unit": "bytes", "dtype": "uint64"})
    total_bwd_bytes: UInt64 = Field(json_schema_extra={"unit": "bytes", "dtype": "uint64"})
    fwd_pkt_len_mean_bytes: NonNegativeFloat = Field(json_schema_extra={"unit": "bytes", "dtype": "float64"})
    fwd_pkt_len_std_bytes: NonNegativeFloat = Field(json_schema_extra={"unit": "bytes", "dtype": "float64", "ddof": 0})
    fwd_pkt_len_max_bytes: UInt32 = Field(json_schema_extra={"unit": "bytes", "dtype": "uint32"})
    fwd_pkt_len_min_bytes: UInt32 = Field(json_schema_extra={"unit": "bytes", "dtype": "uint32"})
    bwd_pkt_len_mean_bytes: NonNegativeFloat = Field(json_schema_extra={"unit": "bytes", "dtype": "float64"})
    bwd_pkt_len_std_bytes: NonNegativeFloat = Field(json_schema_extra={"unit": "bytes", "dtype": "float64", "ddof": 0})
    flow_bytes_per_s: NonNegativeFloat = Field(json_schema_extra={"unit": "bytes/s", "dtype": "float64"})
    flow_packets_per_s: NonNegativeFloat = Field(json_schema_extra={"unit": "packets/s", "dtype": "float64"})
    flow_iat_mean_s: NonNegativeFloat = Field(json_schema_extra={"unit": "seconds", "dtype": "float64"})
    flow_iat_std_s: NonNegativeFloat = Field(json_schema_extra={"unit": "seconds", "dtype": "float64", "ddof": 0})
    fwd_iat_mean_s: NonNegativeFloat = Field(json_schema_extra={"unit": "seconds", "dtype": "float64"})
    fwd_iat_std_s: NonNegativeFloat = Field(json_schema_extra={"unit": "seconds", "dtype": "float64", "ddof": 0})
    bwd_iat_mean_s: NonNegativeFloat = Field(json_schema_extra={"unit": "seconds", "dtype": "float64"})
    bwd_iat_std_s: NonNegativeFloat = Field(json_schema_extra={"unit": "seconds", "dtype": "float64", "ddof": 0})
    syn_flag_count: UInt64 = Field(json_schema_extra={"unit": "packets", "dtype": "uint64"})
    fin_flag_count: UInt64 = Field(json_schema_extra={"unit": "packets", "dtype": "uint64"})
    rst_flag_count: UInt64 = Field(json_schema_extra={"unit": "packets", "dtype": "uint64"})
    psh_flag_count: UInt64 = Field(json_schema_extra={"unit": "packets", "dtype": "uint64"})
    ack_flag_count: UInt64 = Field(json_schema_extra={"unit": "packets", "dtype": "uint64"})
    urg_flag_count: UInt64 = Field(json_schema_extra={"unit": "packets", "dtype": "uint64"})
    down_up_packet_ratio: NonNegativeFloat = Field(json_schema_extra={"unit": "ratio", "dtype": "float64"})
    avg_pkt_size_bytes: NonNegativeFloat = Field(json_schema_extra={"unit": "bytes", "dtype": "float64"})
    init_win_bytes_fwd: UInt32 = Field(json_schema_extra={"unit": "bytes", "dtype": "uint32"})
    active_mean_s: NonNegativeFloat = Field(json_schema_extra={"unit": "seconds", "dtype": "float64"})
    idle_mean_s: NonNegativeFloat = Field(json_schema_extra={"unit": "seconds", "dtype": "float64"})

    @classmethod
    def ordered_feature_names(cls) -> tuple[str, ...]:
        return tuple(cls.model_fields)


class FeatureValidityV1(StrictContractModel):
    fwd_stats_valid: bool
    bwd_stats_valid: bool
    flow_iat_valid: bool
    fwd_iat_valid: bool
    bwd_iat_valid: bool
    ratio_valid: bool
    init_win_valid: bool
    active_mean_valid: bool
    idle_mean_valid: bool


_FEATURE_SEMANTICS: dict[str, Any] = {
    "schema_name": "FlowFeaturesV1",
    "schema_version": SCHEMA_VERSION_V1,
    "numeric_features": [
        ["flow_duration_s", "float64", "seconds"],
        ["total_fwd_packets", "uint64", "packets"],
        ["total_bwd_packets", "uint64", "packets"],
        ["total_fwd_bytes", "uint64", "bytes"],
        ["total_bwd_bytes", "uint64", "bytes"],
        ["fwd_pkt_len_mean_bytes", "float64", "bytes"],
        ["fwd_pkt_len_std_bytes", "float64", "bytes", "ddof=0"],
        ["fwd_pkt_len_max_bytes", "uint32", "bytes"],
        ["fwd_pkt_len_min_bytes", "uint32", "bytes"],
        ["bwd_pkt_len_mean_bytes", "float64", "bytes"],
        ["bwd_pkt_len_std_bytes", "float64", "bytes", "ddof=0"],
        ["flow_bytes_per_s", "float64", "bytes/s"],
        ["flow_packets_per_s", "float64", "packets/s"],
        ["flow_iat_mean_s", "float64", "seconds"],
        ["flow_iat_std_s", "float64", "seconds", "ddof=0"],
        ["fwd_iat_mean_s", "float64", "seconds"],
        ["fwd_iat_std_s", "float64", "seconds", "ddof=0"],
        ["bwd_iat_mean_s", "float64", "seconds"],
        ["bwd_iat_std_s", "float64", "seconds", "ddof=0"],
        ["syn_flag_count", "uint64", "packets"],
        ["fin_flag_count", "uint64", "packets"],
        ["rst_flag_count", "uint64", "packets"],
        ["psh_flag_count", "uint64", "packets"],
        ["ack_flag_count", "uint64", "packets"],
        ["urg_flag_count", "uint64", "packets"],
        ["down_up_packet_ratio", "float64", "ratio"],
        ["avg_pkt_size_bytes", "float64", "bytes"],
        ["init_win_bytes_fwd", "uint32", "bytes"],
        ["active_mean_s", "float64", "seconds"],
        ["idle_mean_s", "float64", "seconds"],
    ],
    "validity_flags": list(FeatureValidityV1.model_fields),
    "rolling_window": {"interval": "[end-horizon,end)", "emission_period_s": 1.0, "rolling_horizon_s": 5.0},
    "placeholder_rule": "zero_with_false_validity_flag_is_not_an_observation",
}
FLOW_FEATURES_V1_SCHEMA_HASH = semantic_hash(_FEATURE_SEMANTICS)


class FlowFeaturesV1(RuntimeRecordV1):
    """Persistent model-independent features plus typed flow metadata."""

    schema_name: Literal["FlowFeaturesV1"] = "FlowFeaturesV1"
    schema_version: Literal[SCHEMA_VERSION_V1] = SCHEMA_VERSION_V1

    flow_record_id: UUID
    numeric: FlowNumericFeaturesV1
    protocol: Protocol
    service_port_bucket: ServicePortBucket
    originator_address: str = Field(min_length=1)
    originator_port: Port | None
    responder_address: str = Field(min_length=1)
    responder_port: Port | None
    capture_id: str = Field(min_length=1)
    scenario_id: str | None = None
    window_start_at_utc: AwareDatetime
    window_end_at_utc: AwareDatetime
    emitted_at_utc: AwareDatetime
    validity: FeatureValidityV1
    extractor_version: str = Field(min_length=1)
    extractor_config_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    schema_hash: str = Field(pattern=r"^[0-9a-f]{64}$")

    @field_validator("originator_address", "responder_address")
    @classmethod
    def require_ip_address(cls, value: str) -> str:
        try:
            return str(ip_address(value))
        except ValueError as exc:
            raise ValueError("must be an IPv4 or IPv6 address") from exc

    @field_validator("window_start_at_utc", "window_end_at_utc", "emitted_at_utc")
    @classmethod
    def require_feature_times_utc(cls, value: datetime) -> datetime:
        if value.utcoffset() != timedelta(0):
            raise ValueError("timestamps must be timezone-aware UTC")
        return value

    @model_validator(mode="after")
    def check_feature_semantics(self) -> "FlowFeaturesV1":
        if self.protocol in {Protocol.TCP, Protocol.UDP}:
            if self.originator_port is None or self.responder_port is None:
                raise ValueError("TCP and UDP features require both ports")
        elif self.originator_port is not None or self.responder_port is not None:
            raise ValueError("ICMP and other features require null ports")
        if self.window_start_at_utc >= self.window_end_at_utc:
            raise ValueError("window start must precede window end")
        if self.emitted_at_utc < self.window_end_at_utc:
            raise ValueError("emission cannot precede its sealed window")
        if self.schema_hash != FLOW_FEATURES_V1_SCHEMA_HASH:
            raise ValueError("schema_hash does not match FlowFeaturesV1 semantic contract")

        numeric = self.numeric
        flags = self.validity
        self._require_zero_when_invalid("fwd_stats_valid", ("fwd_pkt_len_mean_bytes", "fwd_pkt_len_std_bytes", "fwd_pkt_len_max_bytes", "fwd_pkt_len_min_bytes"))
        self._require_zero_when_invalid("bwd_stats_valid", ("bwd_pkt_len_mean_bytes", "bwd_pkt_len_std_bytes"))
        self._require_zero_when_invalid("flow_iat_valid", ("flow_iat_mean_s", "flow_iat_std_s"))
        self._require_zero_when_invalid("fwd_iat_valid", ("fwd_iat_mean_s", "fwd_iat_std_s"))
        self._require_zero_when_invalid("bwd_iat_valid", ("bwd_iat_mean_s", "bwd_iat_std_s"))
        self._require_zero_when_invalid("ratio_valid", ("down_up_packet_ratio",))
        self._require_zero_when_invalid("init_win_valid", ("init_win_bytes_fwd",))
        self._require_zero_when_invalid("active_mean_valid", ("active_mean_s",))
        self._require_zero_when_invalid("idle_mean_valid", ("idle_mean_s",))

        total_packets = numeric.total_fwd_packets + numeric.total_bwd_packets
        expected = {
            "fwd_stats_valid": numeric.total_fwd_packets > 0,
            "bwd_stats_valid": numeric.total_bwd_packets > 0,
            "flow_iat_valid": total_packets >= 2,
            "fwd_iat_valid": numeric.total_fwd_packets >= 2,
            "bwd_iat_valid": numeric.total_bwd_packets >= 2,
            "ratio_valid": numeric.total_fwd_packets > 0,
            "init_win_valid": self.protocol is Protocol.TCP and numeric.total_fwd_packets > 0,
            "active_mean_valid": total_packets > 0,
        }
        for name, expected_value in expected.items():
            if getattr(flags, name) != expected_value:
                raise ValueError(f"{name} conflicts with packet/protocol semantics")
        if self.protocol is not Protocol.TCP and any(
            getattr(numeric, name) != 0
            for name in ("syn_flag_count", "fin_flag_count", "rst_flag_count", "psh_flag_count", "ack_flag_count", "urg_flag_count")
        ):
            raise ValueError("non-TCP features must have zero TCP flag counts")
        return self

    def _require_zero_when_invalid(self, flag_name: str, numeric_names: tuple[str, ...]) -> None:
        if getattr(self.validity, flag_name):
            return
        for name in numeric_names:
            if getattr(self.numeric, name) != 0:
                raise ValueError(f"{name} must be zero when {flag_name}=false")
