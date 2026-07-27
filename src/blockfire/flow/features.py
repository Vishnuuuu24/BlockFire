"""Deterministic exact-30 feature extraction from sealed P1 flow snapshots."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import timedelta
from math import sqrt
from typing import Iterable

from blockfire.contracts.common import semantic_hash
from blockfire.contracts.flow import (
    FLOW_FEATURES_V1_SCHEMA_HASH,
    FeatureValidityV1,
    FlowFeaturesV1,
    FlowNumericFeaturesV1,
    Protocol,
    ServicePortBucket,
)

from .assembler import AssembledSnapshot
from .packets import Packet


_TCP_FIN = 0x01
_TCP_SYN = 0x02
_TCP_RST = 0x04
_TCP_PSH = 0x08
_TCP_ACK = 0x10
_TCP_URG = 0x20


@dataclass(frozen=True, slots=True)
class FeatureExtractorConfig:
    extractor_version: str = "blockfire-flow-features-v1"
    emission_period_s: float = 1.0
    rolling_horizon_s: float = 5.0
    idle_gap_threshold_s: float = 1.0

    def __post_init__(self) -> None:
        for name in ("emission_period_s", "rolling_horizon_s", "idle_gap_threshold_s"):
            if getattr(self, name) <= 0:
                raise ValueError(f"{name} must be positive")

    @property
    def config_hash(self) -> str:
        return semantic_hash(asdict(self))


class FeatureExtractor:
    """Compute the DATA_SPEC.md ordered feature contract without lifetime state."""

    def __init__(self, config: FeatureExtractorConfig | None = None) -> None:
        self.config = config or FeatureExtractorConfig()

    def extract(self, snapshot: AssembledSnapshot) -> FlowFeaturesV1:
        record = snapshot.record
        packets = tuple(sorted(snapshot.packets, key=lambda packet: (packet.captured_at_utc, packet.capture_index)))
        forward = tuple(packet for packet in packets if (packet.source_address, packet.source_port) == (record.originator_address, record.originator_port))
        backward = tuple(
            packet for packet in packets
            if (packet.source_address, packet.source_port) != (record.originator_address, record.originator_port)
        )
        fwd_lengths = tuple(packet.ip_length_bytes for packet in forward)
        bwd_lengths = tuple(packet.ip_length_bytes for packet in backward)
        duration = _duration(packets)
        rate_interval = max(duration, self.config.emission_period_s)
        flow_iats = _iats(packets)
        fwd_iats = _iats(forward)
        bwd_iats = _iats(backward)
        active_mean, idle_mean, idle_valid = _active_idle(packets, self.config.idle_gap_threshold_s)
        total_bytes = sum(packet.ip_length_bytes for packet in packets)
        total_packets = len(packets)
        is_tcp = record.protocol is Protocol.TCP
        numeric = FlowNumericFeaturesV1(
            flow_duration_s=duration,
            total_fwd_packets=len(forward), total_bwd_packets=len(backward),
            total_fwd_bytes=sum(fwd_lengths), total_bwd_bytes=sum(bwd_lengths),
            fwd_pkt_len_mean_bytes=_mean(fwd_lengths), fwd_pkt_len_std_bytes=_std(fwd_lengths),
            fwd_pkt_len_max_bytes=max(fwd_lengths, default=0), fwd_pkt_len_min_bytes=min(fwd_lengths, default=0),
            bwd_pkt_len_mean_bytes=_mean(bwd_lengths), bwd_pkt_len_std_bytes=_std(bwd_lengths),
            flow_bytes_per_s=total_bytes / rate_interval, flow_packets_per_s=total_packets / rate_interval,
            flow_iat_mean_s=_mean(flow_iats), flow_iat_std_s=_std(flow_iats),
            fwd_iat_mean_s=_mean(fwd_iats), fwd_iat_std_s=_std(fwd_iats),
            bwd_iat_mean_s=_mean(bwd_iats), bwd_iat_std_s=_std(bwd_iats),
            syn_flag_count=_flag_count(packets, _TCP_SYN) if is_tcp else 0,
            fin_flag_count=_flag_count(packets, _TCP_FIN) if is_tcp else 0,
            rst_flag_count=_flag_count(packets, _TCP_RST) if is_tcp else 0,
            psh_flag_count=_flag_count(packets, _TCP_PSH) if is_tcp else 0,
            ack_flag_count=_flag_count(packets, _TCP_ACK) if is_tcp else 0,
            urg_flag_count=_flag_count(packets, _TCP_URG) if is_tcp else 0,
            down_up_packet_ratio=len(backward) / len(forward) if forward else 0.0,
            avg_pkt_size_bytes=total_bytes / total_packets if total_packets else 0.0,
            init_win_bytes_fwd=(forward[0].tcp_window_bytes or 0) if is_tcp and forward else 0,
            active_mean_s=active_mean, idle_mean_s=idle_mean,
        )
        validity = FeatureValidityV1(
            fwd_stats_valid=bool(forward), bwd_stats_valid=bool(backward),
            flow_iat_valid=len(packets) >= 2, fwd_iat_valid=len(forward) >= 2, bwd_iat_valid=len(backward) >= 2,
            ratio_valid=bool(forward), init_win_valid=is_tcp and bool(forward),
            active_mean_valid=bool(packets), idle_mean_valid=idle_valid,
        )
        return FlowFeaturesV1(
            record_id=record.record_id, correlation_id=record.correlation_id, created_at_utc=record.emitted_at_utc,
            producer_version=self.config.extractor_version, flow_record_id=record.record_id, numeric=numeric,
            protocol=record.protocol, service_port_bucket=_service_bucket(record.responder_port),
            originator_address=record.originator_address, originator_port=record.originator_port,
            responder_address=record.responder_address, responder_port=record.responder_port,
            capture_id=record.capture_id, scenario_id=record.scenario_id,
            window_start_at_utc=record.window_start_at_utc, window_end_at_utc=record.window_end_at_utc,
            emitted_at_utc=record.emitted_at_utc, validity=validity,
            extractor_version=self.config.extractor_version, extractor_config_hash=self.config.config_hash,
            schema_hash=FLOW_FEATURES_V1_SCHEMA_HASH,
        )


def _duration(packets: tuple[Packet, ...]) -> float:
    return max((packets[-1].captured_at_utc - packets[0].captured_at_utc).total_seconds(), 0.0) if packets else 0.0


def _iats(packets: tuple[Packet, ...]) -> tuple[float, ...]:
    return tuple((right.captured_at_utc - left.captured_at_utc).total_seconds() for left, right in zip(packets, packets[1:]))


def _mean(values: Iterable[float | int]) -> float:
    items = tuple(values)
    return sum(items) / len(items) if items else 0.0


def _std(values: Iterable[float | int]) -> float:
    items = tuple(values)
    if len(items) < 2:
        return 0.0
    mean = _mean(items)
    return sqrt(sum((value - mean) ** 2 for value in items) / len(items))


def _flag_count(packets: Iterable[Packet], flag: int) -> int:
    return sum(bool(packet.tcp_flags & flag) for packet in packets)


def _active_idle(packets: tuple[Packet, ...], threshold_s: float) -> tuple[float, float, bool]:
    if not packets:
        return 0.0, 0.0, False
    bursts: list[list[Packet]] = [[packets[0]]]
    idle_gaps: list[float] = []
    for prior, current in zip(packets, packets[1:]):
        gap = (current.captured_at_utc - prior.captured_at_utc).total_seconds()
        if gap > threshold_s:
            idle_gaps.append(gap)
            bursts.append([current])
        else:
            bursts[-1].append(current)
    durations = [(burst[-1].captured_at_utc - burst[0].captured_at_utc).total_seconds() for burst in bursts]
    return _mean(durations), _mean(idle_gaps), bool(idle_gaps)


def _service_bucket(port: int | None) -> ServicePortBucket:
    if port is None:
        return ServicePortBucket.NONE
    if port <= 1023:
        return ServicePortBucket.WELL_KNOWN
    if port <= 49151:
        return ServicePortBucket.REGISTERED
    return ServicePortBucket.DYNAMIC
