"""Small, dependency-free packet representation and classic-PCAP reader.

The reader intentionally supports only the replay fixture envelope used by P1:
Ethernet II carrying IPv4 TCP, UDP, ICMP, or another IPv4 protocol.  Unsupported
link layers and malformed records fail closed instead of guessing feature input.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Address
from pathlib import Path
import struct
from typing import Iterable

from blockfire.contracts.flow import Protocol


@dataclass(frozen=True, slots=True)
class Packet:
    """Normalized captured IP packet used by replay flow assembly."""

    captured_at_utc: datetime
    source_address: str
    destination_address: str
    protocol: Protocol
    ip_length_bytes: int
    source_port: int | None = None
    destination_port: int | None = None
    tcp_flags: int = 0
    tcp_window_bytes: int | None = None
    capture_index: int = 0

    def __post_init__(self) -> None:
        if self.captured_at_utc.tzinfo is None or self.captured_at_utc.utcoffset() != timedelta(0):
            raise ValueError("captured_at_utc must be timezone-aware UTC")
        if self.ip_length_bytes < 0:
            raise ValueError("ip_length_bytes must be non-negative")
        if self.protocol in {Protocol.TCP, Protocol.UDP}:
            if self.source_port is None or self.destination_port is None:
                raise ValueError("TCP and UDP packets require both ports")
        elif self.source_port is not None or self.destination_port is not None:
            raise ValueError("ICMP and other packets require null ports")


def read_pcap_packets(source: str | Path | bytes) -> tuple[Packet, ...]:
    """Decode a classic libpcap byte stream into normalized replay packets.

    PCAPNG, non-Ethernet captures, IPv6, VLAN framing, and truncated packets are
    deliberately outside this narrow P1 fixture reader and raise ``ValueError``.
    """

    raw = source if isinstance(source, bytes) else Path(source).read_bytes()
    if len(raw) < 24:
        raise ValueError("PCAP is shorter than its global header")
    magic = raw[:4]
    formats = {
        b"\xd4\xc3\xb2\xa1": ("<", False),
        b"\xa1\xb2\xc3\xd4": (">", False),
        b"\x4d\x3c\xb2\xa1": ("<", True),
        b"\xa1\xb2\x3c\x4d": (">", True),
    }
    try:
        byte_order, nanoseconds = formats[magic]
    except KeyError as exc:
        raise ValueError("unsupported PCAP magic number") from exc
    _, _, _, _, _, _, link_type = struct.unpack_from(f"{byte_order}IHHIIII", raw, 0)
    if link_type != 1:
        raise ValueError("P1 replay reader supports Ethernet link type only")

    offset = 24
    index = 0
    packets: list[Packet] = []
    while offset < len(raw):
        if len(raw) - offset < 16:
            raise ValueError("truncated PCAP packet header")
        seconds, fraction, included_length, original_length = struct.unpack_from(f"{byte_order}IIII", raw, offset)
        offset += 16
        if included_length != original_length:
            raise ValueError("truncated PCAP packets are not valid golden replay input")
        if len(raw) - offset < included_length:
            raise ValueError("truncated PCAP packet payload")
        frame = raw[offset : offset + included_length]
        offset += included_length
        packets.append(_parse_ethernet_ipv4(frame, seconds, fraction, nanoseconds, index))
        index += 1
    return tuple(packets)


def _parse_ethernet_ipv4(frame: bytes, seconds: int, fraction: int, nanoseconds: bool, index: int) -> Packet:
    if len(frame) < 14 or frame[12:14] != b"\x08\x00":
        raise ValueError("P1 replay reader requires Ethernet II IPv4 frames")
    ip = frame[14:]
    if len(ip) < 20 or ip[0] >> 4 != 4:
        raise ValueError("invalid IPv4 header")
    header_len = (ip[0] & 0x0F) * 4
    if header_len < 20 or len(ip) < header_len:
        raise ValueError("invalid IPv4 header length")
    ip_length = struct.unpack_from("!H", ip, 2)[0]
    if ip_length < header_len or len(ip) < ip_length:
        raise ValueError("truncated IPv4 packet")
    protocol_number = ip[9]
    source = str(IPv4Address(ip[12:16]))
    destination = str(IPv4Address(ip[16:20]))
    timestamp = datetime.fromtimestamp(seconds, UTC) + timedelta(microseconds=fraction / (1000 if nanoseconds else 1))
    if protocol_number == 6:
        if ip_length < header_len + 20:
            raise ValueError("truncated TCP header")
        source_port, destination_port = struct.unpack_from("!HH", ip, header_len)
        tcp_header_len = (ip[header_len + 12] >> 4) * 4
        if tcp_header_len < 20 or ip_length < header_len + tcp_header_len:
            raise ValueError("invalid TCP header length")
        return Packet(timestamp, source, destination, Protocol.TCP, ip_length, source_port, destination_port, ip[header_len + 13], struct.unpack_from("!H", ip, header_len + 14)[0], index)
    if protocol_number == 17:
        if ip_length < header_len + 8:
            raise ValueError("truncated UDP header")
        source_port, destination_port = struct.unpack_from("!HH", ip, header_len)
        return Packet(timestamp, source, destination, Protocol.UDP, ip_length, source_port, destination_port, capture_index=index)
    protocol = Protocol.ICMP if protocol_number in {1, 58} else Protocol.OTHER
    return Packet(timestamp, source, destination, protocol, ip_length, capture_index=index)
