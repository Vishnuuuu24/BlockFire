"""Bidirectional, rolling-window FlowRecordV1 assembly for replay."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from hashlib import sha256
import json
from typing import Iterable
from uuid import NAMESPACE_URL, UUID, uuid5

from blockfire.contracts.flow import (
    CaptureCompleteness,
    CapturePlacement,
    FlowRecordV1,
    FlowValidityV1,
    PacketSummaryV1,
    Protocol,
)

from .packets import Packet


_TCP_FIN = 0x01
_TCP_SYN = 0x02
_TCP_RST = 0x04
_TCP_ACK = 0x10


@dataclass(frozen=True, slots=True)
class FlowAssemblerConfig:
    capture_id: str
    scenario_id: str | None = None
    producer_version: str = "blockfire-p1"
    emission_period_s: float = 1.0
    rolling_horizon_s: float = 5.0
    flow_idle_timeout_s: float = 60.0
    capture_placement: CapturePlacement = CapturePlacement.REPLAY
    capture_drop_observed: bool = False
    pcap_truncated: bool = False
    t0_utc: datetime | None = None

    def __post_init__(self) -> None:
        if not self.capture_id:
            raise ValueError("capture_id must be non-empty")
        for name in ("emission_period_s", "rolling_horizon_s", "flow_idle_timeout_s"):
            if getattr(self, name) <= 0:
                raise ValueError(f"{name} must be positive")
        if self.t0_utc is not None and (self.t0_utc.tzinfo is None or self.t0_utc.utcoffset() != timedelta(0)):
            raise ValueError("t0_utc must be timezone-aware UTC")


@dataclass(frozen=True, slots=True)
class AssembledSnapshot:
    """Sealed flow record plus the exact current-window packets it summarizes."""

    record: FlowRecordV1
    packets: tuple[Packet, ...]
    emission_seq: int


@dataclass(slots=True)
class _FlowState:
    instance_seq: int
    conversation_key_id: str
    flow_instance_id: str
    originator_address: str
    originator_port: int | None
    responder_address: str
    responder_port: int | None
    protocol: Protocol
    first_observed_utc: datetime
    packets: list[Packet] = field(default_factory=list)
    syn_start_observed: bool = False
    terminated: bool = False
    emission_seq: int = 0

    @property
    def last_observed_utc(self) -> datetime:
        return max(packet.captured_at_utc for packet in self.packets)


class FlowAssembler:
    """Assemble packets into directed flow instances and seal fixed windows.

    Callers ingest packets in capture order.  ``seal_until`` seals every cadence
    boundary after the previous seal up to and including ``end_time``; packets
    that arrive after a boundary can never revise that already-emitted snapshot.
    """

    def __init__(self, config: FlowAssemblerConfig) -> None:
        self.config = config
        self._states: dict[tuple[object, ...], _FlowState] = {}
        self._closed_states: list[_FlowState] = []
        self._last_sealed_utc: datetime | None = config.t0_utc
        self._instance_sequences: dict[tuple[object, ...], int] = {}

    def ingest(self, packet: Packet) -> None:
        key = _tuple_key(packet)
        state = self._states.get(key)
        new_syn = packet.protocol is Protocol.TCP and _has(packet, _TCP_SYN) and not _has(packet, _TCP_ACK)
        expired = state is not None and packet.captured_at_utc - state.last_observed_utc > timedelta(seconds=self.config.flow_idle_timeout_s)
        if state is None or expired or (new_syn and state.terminated):
            if state is not None:
                # A reused tuple starts a new current instance, but the prior
                # instance remains eligible for snapshots until its packets age
                # out of the rolling horizon.
                self._closed_states.append(state)
            state = self._new_state(key, packet)
            self._states[key] = state
        state.packets.append(packet)
        state.terminated = state.terminated or (packet.protocol is Protocol.TCP and (_has(packet, _TCP_FIN) or _has(packet, _TCP_RST)))

    def seal_until(self, end_time: datetime) -> list[AssembledSnapshot]:
        """Return immutable snapshots for cadence boundaries through ``end_time``."""

        _require_utc(end_time, "end_time")
        if self._last_sealed_utc is None:
            self._last_sealed_utc = _floor_boundary(end_time, self.config.emission_period_s)
            return []
        if end_time < self._last_sealed_utc:
            raise ValueError("end_time cannot precede a previously sealed boundary")
        snapshots: list[AssembledSnapshot] = []
        boundary = self._last_sealed_utc + timedelta(seconds=self.config.emission_period_s)
        while boundary <= end_time:
            snapshots.extend(self._seal_boundary(boundary))
            self._last_sealed_utc = boundary
            boundary += timedelta(seconds=self.config.emission_period_s)
        return snapshots

    def _new_state(self, key: tuple[object, ...], packet: Packet) -> _FlowState:
        sequence = self._instance_sequences.get(key, 0) + 1
        self._instance_sequences[key] = sequence
        conversation_key_id = _hash_id({
            "capture_id": self.config.capture_id,
            "protocol": packet.protocol.value,
            "originator_ip": packet.source_address,
            "originator_port": packet.source_port,
            "responder_ip": packet.destination_address,
            "responder_port": packet.destination_port,
        })
        flow_instance_id = _hash_id({
            "conversation_key_id": conversation_key_id,
            "flow_instance_seq": sequence,
            "first_observed_utc": packet.captured_at_utc.isoformat(),
        })
        return _FlowState(
            sequence, conversation_key_id, flow_instance_id,
            packet.source_address, packet.source_port, packet.destination_address, packet.destination_port,
            packet.protocol, packet.captured_at_utc,
            syn_start_observed=packet.protocol is Protocol.TCP and _has(packet, _TCP_SYN) and not _has(packet, _TCP_ACK),
        )

    def _seal_boundary(self, window_end: datetime) -> list[AssembledSnapshot]:
        window_start = window_end - timedelta(seconds=self.config.rolling_horizon_s)
        result: list[AssembledSnapshot] = []
        for state in (*self._closed_states, *self._states.values()):
            packets = tuple(sorted((
                packet for packet in state.packets
                if window_start <= packet.captured_at_utc < window_end
            ), key=lambda packet: (packet.captured_at_utc, packet.capture_index)))
            if not packets:
                continue
            state.emission_seq += 1
            snapshot_id = _hash_id({
                "flow_instance_id": state.flow_instance_id,
                "window_start_utc": window_start.isoformat(),
                "window_end_utc": window_end.isoformat(),
                "emission_seq": state.emission_seq,
                "schema_version": "1.0.0",
            })
            forward = tuple(packet for packet in packets if _is_forward(state, packet))
            backward = tuple(packet for packet in packets if not _is_forward(state, packet))
            record = FlowRecordV1(
                record_id=uuid5(NAMESPACE_URL, f"blockfire:flow-record:{snapshot_id}"),
                correlation_id=uuid5(NAMESPACE_URL, f"blockfire:flow-correlation:{state.flow_instance_id}"),
                created_at_utc=window_end,
                producer_version=self.config.producer_version,
                capture_id=self.config.capture_id,
                scenario_id=self.config.scenario_id,
                window_id=f"{self.config.capture_id}:{window_end.isoformat()}",
                conversation_key_id=state.conversation_key_id,
                flow_instance_seq=state.instance_seq,
                flow_instance_id=state.flow_instance_id,
                snapshot_id=snapshot_id,
                originator_address=state.originator_address,
                originator_port=state.originator_port,
                responder_address=state.responder_address,
                responder_port=state.responder_port,
                protocol=state.protocol,
                first_packet_at_utc=packets[0].captured_at_utc,
                last_packet_at_utc=packets[-1].captured_at_utc,
                window_start_at_utc=window_start,
                window_end_at_utc=window_end,
                emitted_at_utc=window_end,
                forward=PacketSummaryV1(packet_count=len(forward), byte_count=sum(packet.ip_length_bytes for packet in forward)),
                backward=PacketSummaryV1(packet_count=len(backward), byte_count=sum(packet.ip_length_bytes for packet in backward)),
                capture_completeness=_completeness(state, self.config),
                validity=FlowValidityV1(
                    direction_inferred=not state.syn_start_observed,
                    capture_drop_observed=self.config.capture_drop_observed,
                    pcap_truncated=self.config.pcap_truncated,
                    tcp_syn_start_observed=state.syn_start_observed,
                    termination_observed=state.terminated,
                ),
                capture_placement=self.config.capture_placement,
            )
            result.append(AssembledSnapshot(record, packets, state.emission_seq))
        return result


def _tuple_key(packet: Packet) -> tuple[object, ...]:
    endpoints = ((packet.source_address, packet.source_port), (packet.destination_address, packet.destination_port))
    return (packet.protocol.value, *sorted(endpoints))


def _is_forward(state: _FlowState, packet: Packet) -> bool:
    return (packet.source_address, packet.source_port) == (state.originator_address, state.originator_port)


def _has(packet: Packet, flag: int) -> bool:
    return bool(packet.tcp_flags & flag)


def _completeness(state: _FlowState, config: FlowAssemblerConfig) -> CaptureCompleteness:
    if config.capture_drop_observed or config.pcap_truncated:
        return CaptureCompleteness.INCOMPLETE
    if state.protocol is not Protocol.TCP:
        return CaptureCompleteness.UNKNOWN
    return CaptureCompleteness.COMPLETE if state.syn_start_observed and state.terminated else CaptureCompleteness.UNKNOWN


def _hash_id(value: object) -> str:
    # Identifier payloads contain only strings, integers, and null, for which
    # this UTF-8 sorted representation is RFC-8785/JCS-compatible.
    return sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest()


def _require_utc(value: datetime, name: str) -> None:
    if value.tzinfo is None or value.utcoffset() != timedelta(0):
        raise ValueError(f"{name} must be timezone-aware UTC")


def _floor_boundary(value: datetime, period_s: float) -> datetime:
    epoch = datetime(1970, 1, 1, tzinfo=UTC)
    elapsed_s = (value - epoch).total_seconds()
    return epoch + timedelta(seconds=(elapsed_s // period_s) * period_s)
