"""P2-W03 OVS mirror capture and explicit loss/reconciliation accounting."""

from __future__ import annotations

from dataclasses import asdict, dataclass
import os
from pathlib import Path
import re
import signal
import struct
import subprocess
import time
from typing import Sequence

from .safety import (
    CORE_BRIDGE,
    CommandResult,
    CommandRunner,
    LabSafetyError,
    OwnedObjectRegistry,
    PROJECT_PORT_NAMES,
    SubprocessRunner,
)


MIRROR_PORT = PROJECT_PORT_NAMES[0]
CAPTURE_ACTION_ID = 0xC0A00001
CAPTURE_COOKIE = "0xb10cf100c0a00001"
CAPTURE_TABLE = 10
CAPTURE_PRIORITY = 100


class CaptureError(LabSafetyError):
    """Capture/mirror setup, parsing, or reconciliation failed."""


@dataclass(frozen=True, slots=True)
class CaptureCounters:
    """Counters at each separately observable capture boundary."""

    ovs_capture_tx_packets: int
    ovs_capture_tx_dropped: int
    interface_rx_packets: int
    interface_rx_dropped: int
    interface_raw_rx_packets: int
    pcap_packets: int
    pcap_kernel_dropped: int
    ipv4_pcap_packets: int
    extracted_packets: int


@dataclass(frozen=True, slots=True)
class CaptureReconciliation:
    counters: CaptureCounters
    ovs_to_interface_delta: int
    interface_to_pcap_delta: int
    pcap_to_extractor_delta: int
    non_ipv4_packets: int
    capture_degraded: bool
    reason_codes: tuple[str, ...]

    def as_dict(self) -> dict[str, object]:
        return {**asdict(self.counters), "ovs_to_interface_delta": self.ovs_to_interface_delta,
                "interface_to_pcap_delta": self.interface_to_pcap_delta,
                "pcap_to_extractor_delta": self.pcap_to_extractor_delta,
                "non_ipv4_packets": self.non_ipv4_packets,
                "capture_degraded": self.capture_degraded, "reason_codes": list(self.reason_codes)}


def reconcile_counters(counters: CaptureCounters) -> CaptureReconciliation:
    reasons: list[str] = []
    ovs_to_interface = counters.ovs_capture_tx_packets - counters.interface_rx_packets
    interface_to_pcap = counters.interface_rx_packets - counters.pcap_packets
    pcap_to_extractor = counters.ipv4_pcap_packets - counters.extracted_packets
    if counters.ovs_capture_tx_dropped:
        reasons.append("OVS_CAPTURE_DROP")
    if counters.interface_rx_dropped:
        reasons.append("INTERFACE_DROP")
    if counters.pcap_kernel_dropped:
        reasons.append("LIBPCAP_KERNEL_DROP")
    if ovs_to_interface:
        reasons.append("OVS_INTERFACE_COUNT_MISMATCH")
    if interface_to_pcap:
        reasons.append("INTERFACE_PCAP_COUNT_MISMATCH")
    if pcap_to_extractor:
        reasons.append("PCAP_EXTRACTION_COUNT_MISMATCH")
    if counters.ipv4_pcap_packets > counters.pcap_packets:
        reasons.append("IPV4_PCAP_COUNT_INVALID")
    return CaptureReconciliation(
        counters, ovs_to_interface, interface_to_pcap, pcap_to_extractor,
        counters.pcap_packets - counters.ipv4_pcap_packets, bool(reasons), tuple(reasons),
    )


def _parse_capture_flow_packets(value: str) -> int:
    """Read the exact clone-flow packet counter from OVS OpenFlow stats."""
    matching = [line for line in value.splitlines() if CAPTURE_COOKIE in line.lower()]
    if len(matching) != 1:
        raise CaptureError("expected exactly one BlockFire capture clone flow")
    packets = re.search(r"\bn_packets=(\d+)", matching[0])
    if packets is None:
        raise CaptureError("BlockFire capture clone flow had no packet counter")
    return int(packets.group(1))


def _parse_openflow_port_capture_direction(value: str) -> int:
    # This OVS internal interface reports switch-to-host clone egress as RX;
    # the host-visible direction is the inverse of the OpenFlow port label.
    rx_line = next((line for line in value.splitlines() if "rx pkts=" in line.lower()), None)
    if rx_line is None:
        raise CaptureError("OpenFlow monitor-port statistics contained no rx counter")
    packets = re.search(r"rx\s+pkts=(\d+)", rx_line, flags=re.IGNORECASE)
    if packets is None:
        raise CaptureError("OpenFlow monitor-port rx statistic was malformed")
    return int(packets.group(1))


def _read_stat(interface: str, name: str) -> int:
    path = Path("/sys/class/net") / interface / "statistics" / name
    try:
        return int(path.read_text(encoding="ascii").strip())
    except (OSError, ValueError) as exc:
        raise CaptureError(f"unable to read interface statistic {interface}/{name}") from exc


def count_classic_pcap_packets(path: Path) -> int:
    """Count records without interpreting packet content or requiring Scapy."""
    with path.open("rb") as source:
        header = source.read(24)
        if len(header) != 24:
            raise CaptureError("PCAP global header is missing or truncated")
        magic = header[:4]
        endian = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">", b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\x3c\x4d": ">"}.get(magic)
        if endian is None:
            raise CaptureError("capture is not classic PCAP")
        count = 0
        while True:
            packet_header = source.read(16)
            if not packet_header:
                return count
            if len(packet_header) != 16:
                raise CaptureError("PCAP packet header is truncated")
            _sec, _fraction, captured_length, _wire_length = struct.unpack(f"{endian}IIII", packet_header)
            if len(source.read(captured_length)) != captured_length:
                raise CaptureError("PCAP packet body is truncated")
            count += 1


def extract_ipv4_classic_pcap(source_path: Path, destination_path: Path) -> int:
    """Write an Ethernet/IPv4-only classic-PCAP derivative for the P1 reader.

    The raw mirror PCAP remains the accounting source.  This explicit derivative
    makes non-IPv4 traffic (for example ARP) observable rather than silently
    excluding it in tcpdump and then comparing incomparable counters.
    """
    with source_path.open("rb") as source:
        global_header = source.read(24)
        if len(global_header) != 24:
            raise CaptureError("PCAP global header is missing or truncated")
        magic = global_header[:4]
        endian = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">", b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\x3c\x4d": ">"}.get(magic)
        if endian is None:
            raise CaptureError("capture is not classic PCAP")
        destination_path.parent.mkdir(parents=True, exist_ok=True)
        written = 0
        with destination_path.open("wb") as destination:
            destination.write(global_header)
            while True:
                packet_header = source.read(16)
                if not packet_header:
                    return written
                if len(packet_header) != 16:
                    raise CaptureError("PCAP packet header is truncated")
                _sec, _fraction, captured_length, _wire_length = struct.unpack(f"{endian}IIII", packet_header)
                frame = source.read(captured_length)
                if len(frame) != captured_length:
                    raise CaptureError("PCAP packet body is truncated")
                if len(frame) >= 14 and frame[12:14] == b"\x08\x00":
                    destination.write(packet_header)
                    destination.write(frame)
                    written += 1


class OvsMirrorCapture:
    """Creates an IPv4 OpenFlow clone-to-monitor capture point and tcpdump."""

    def __init__(
        self, registry: OwnedObjectRegistry, *, bridge: str = CORE_BRIDGE, runner: CommandRunner | None = None,
        interface: str = MIRROR_PORT,
    ) -> None:
        if bridge != CORE_BRIDGE or interface != MIRROR_PORT:
            raise CaptureError("P2 capture may target only the manifest core and reserved monitor port")
        self.registry = registry
        self.bridge = bridge
        self.interface = interface
        self.runner = runner or SubprocessRunner()
        self._process: subprocess.Popen[str] | None = None
        self._stderr = ""
        self._ofport: int | None = None

    def install(self) -> None:
        # Persist ownership before mutable OVS operations, making crash cleanup safe.
        self.registry.record_port(self.interface)
        self.registry.record_flow(CAPTURE_ACTION_ID)
        self.registry.persist()
        setup_commands = (
            ("ovs-vsctl", "--may-exist", "add-port", self.bridge, self.interface, "--", "set", "Interface", self.interface, "type=internal"),
            # This interface exists only for the ephemeral IPv4 replay capture.
            # Disable its host-namespace IPv6 link-local traffic before it is
            # raised, so SPAN accounting is not polluted by monitor-originated
            # router solicitations outside the replay envelope.
            ("sysctl", "-q", "-w", f"net.ipv6.conf.{self.interface}.disable_ipv6=1"),
            ("ip", "link", "set", "dev", self.interface, "up"),
        )
        for args in setup_commands:
            result = self.runner.run(args)
            if result.returncode != 0:
                raise CaptureError(f"monitor-port setup failed: {' '.join(args)}")
        port = self.runner.run(("ovs-vsctl", "get", "Interface", self.interface, "ofport"))
        if port.returncode != 0:
            raise CaptureError("unable to resolve the monitor OpenFlow port")
        try:
            ofport = int(port.stdout.strip())
        except ValueError as exc:
            raise CaptureError("monitor interface had no numeric OpenFlow port") from exc
        if ofport <= 0:
            raise CaptureError("monitor interface was not ready for OpenFlow capture")
        self._ofport = ofport
        clone = f"cookie={CAPTURE_COOKIE},table={CAPTURE_TABLE},priority={CAPTURE_PRIORITY},ip,actions=output:{ofport},goto_table:20"
        result = self.runner.run(("ovs-ofctl", "-O", "OpenFlow13", "add-flow", self.bridge, clone))
        if result.returncode != 0:
            raise CaptureError("IPv4 clone-capture flow installation failed")

    def start(self, pcap_path: Path) -> None:
        if self._process is not None:
            raise CaptureError("capture process is already running")
        pcap_path.parent.mkdir(parents=True, exist_ok=True)
        self._process = subprocess.Popen(
            ["tcpdump", "--immediate-mode", "-U", "-n", "-i", self.interface, "-w", str(pcap_path)],
            text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        # Surface an interface/filter/startup failure before the live scenario
        # begins, rather than later misreporting it as a missing capture file.
        time.sleep(0.15)
        if self._process.poll() is not None:
            _stdout, stderr = self._process.communicate()
            self._process = None
            raise CaptureError(f"tcpdump failed to start: {stderr.strip() or 'no stderr'}")

    def stop(self, *, timeout_s: float = 10.0) -> str:
        if self._process is None:
            return self._stderr
        # tcpdump handles SIGINT as its normal close path and flushes accepted
        # packets to the PCAP.  SIGTERM can leave a small accepted-but-unwritten
        # tail that must not be mistaken for a capture loss.
        self._process.send_signal(signal.SIGINT)
        try:
            _stdout, stderr = self._process.communicate(timeout=timeout_s)
        except subprocess.TimeoutExpired:
            self._process.kill()
            _stdout, stderr = self._process.communicate(timeout=timeout_s)
            raise CaptureError("tcpdump did not stop within the configured bound")
        self._process = None
        self._stderr = stderr
        if not self._stderr:
            raise CaptureError("tcpdump emitted no capture summary")
        return self._stderr

    def counters(self, pcap_path: Path, *, ipv4_pcap_packets: int, extracted_packets: int) -> CaptureCounters:
        if self._ofport is None:
            raise CaptureError("monitor OpenFlow port was not installed")
        result = self.runner.run(("ovs-ofctl", "-O", "OpenFlow13", "dump-ports", self.bridge, str(self._ofport)))
        if result.returncode != 0:
            raise CaptureError("unable to query the OVS clone-capture egress port")
        ovs_tx = _parse_openflow_port_capture_direction(result.stdout)
        kernel_drop_match = re.search(r"(\d+) packets dropped by kernel", self._stderr)
        kernel_drops = int(kernel_drop_match.group(1)) if kernel_drop_match else 0
        return CaptureCounters(
            ovs_capture_tx_packets=ovs_tx,
            ovs_capture_tx_dropped=0,
            # This raw capture has no BPF exclusions, so OVS monitor-port RX,
            # Linux interface RX, and classic-PCAP records share one envelope.
            interface_rx_packets=_read_stat(self.interface, "rx_packets"),
            interface_rx_dropped=_read_stat(self.interface, "rx_dropped"),
            interface_raw_rx_packets=_read_stat(self.interface, "rx_packets"),
            pcap_packets=count_classic_pcap_packets(pcap_path),
            pcap_kernel_dropped=kernel_drops,
            ipv4_pcap_packets=ipv4_pcap_packets,
            extracted_packets=extracted_packets,
        )
