from __future__ import annotations

from pathlib import Path
import struct
import tempfile
import unittest

from blockfire.lab.capture import CAPTURE_COOKIE, CaptureCounters, _parse_capture_flow_packets, _parse_openflow_port_capture_direction, count_classic_pcap_packets, extract_ipv4_classic_pcap, reconcile_counters


class CaptureTests(unittest.TestCase):
    def test_reconciliation_marks_every_loss_or_count_gap_degraded(self) -> None:
        clean = reconcile_counters(CaptureCounters(10, 0, 10, 0, 11, 10, 0, 8, 8))
        self.assertFalse(clean.capture_degraded)
        mismatch = reconcile_counters(CaptureCounters(10, 1, 9, 0, 12, 8, 2, 7, 6))
        self.assertTrue(mismatch.capture_degraded)
        self.assertEqual(mismatch.reason_codes, ("OVS_CAPTURE_DROP", "LIBPCAP_KERNEL_DROP", "OVS_INTERFACE_COUNT_MISMATCH", "INTERFACE_PCAP_COUNT_MISMATCH", "PCAP_EXTRACTION_COUNT_MISMATCH"))

    def test_classic_pcap_counter_rejects_truncation(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            good = Path(directory) / "good.pcap"
            good.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20 + struct.pack("<IIII", 1, 2, 3, 3) + b"abc")
            self.assertEqual(count_classic_pcap_packets(good), 1)
            bad = Path(directory) / "bad.pcap"
            bad.write_bytes(good.read_bytes()[:-1])
            with self.assertRaises(Exception):
                count_classic_pcap_packets(bad)

    def test_ipv4_derivative_retains_only_ethernet_ipv4_records(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "raw.pcap"
            destination = Path(directory) / "ipv4.pcap"
            ipv4 = b"\x00" * 12 + b"\x08\x00" + b"\x45" + b"\x00" * 31
            arp = b"\x00" * 12 + b"\x08\x06" + b"\x00" * 28
            source.write_bytes(
                b"\xd4\xc3\xb2\xa1" + b"\x00" * 20
                + struct.pack("<IIII", 1, 0, len(ipv4), len(ipv4)) + ipv4
                + struct.pack("<IIII", 2, 0, len(arp), len(arp)) + arp
            )
            self.assertEqual(extract_ipv4_classic_pcap(source, destination), 1)
            self.assertEqual(count_classic_pcap_packets(destination), 1)

    def test_clone_flow_counter_is_the_ovs_capture_boundary(self) -> None:
        self.assertEqual(_parse_capture_flow_packets(f" cookie={CAPTURE_COOKIE}, duration=1.0s, table=10, n_packets=9, n_bytes=20, priority=100,ip actions=output:7,goto_table:20"), 9)
        self.assertEqual(_parse_openflow_port_capture_direction(" port 7: rx pkts=9, bytes=20\n          tx pkts=2, bytes=3, drop=0"), 9)


if __name__ == "__main__":
    unittest.main()
