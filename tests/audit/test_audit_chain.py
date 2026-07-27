"""T-AUD-001/002/003 tests for the P1 ADR-007 implementation."""

from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
import tempfile
import unittest

from blockfire.audit import (
    AuditVerifier,
    AuditWriter,
    CheckpointReceiver,
    CheckpointRejectedError,
    CheckpointSubmission,
    PartialAuditRecordError,
    VerificationState,
    canonicalize_rfc8785,
    generate_ed25519_private_key,
    public_key_raw_hex,
)
from blockfire.audit.chain import SignedCheckpointV1, checkpoint_hash, event_hash, payload_hash


class AuditChainTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary_directory.name)
        self.log_path = self.root / "audit.jsonl"
        self.writer = AuditWriter("replay-node", "golden-log", self.log_path)

    def tearDown(self) -> None:
        self.temporary_directory.cleanup()

    def test_writer_is_canonical_and_chain_verifies(self) -> None:
        first = self.writer.append(
            "FLOW_OBSERVED",
            {"flow_id": "f-1", "duration": 0.000001, "rate": 1e21},
            event_at_utc=datetime(2026, 7, 27, tzinfo=UTC),
        )
        second = self.writer.append("POLICY_DECISION", {"decision_id": "d-1", "action": "BLOCK"})
        self.assertEqual(first.event_seq, 1)
        self.assertEqual(second.previous_event_hash, first.event_hash)
        raw_lines = self.log_path.read_bytes().splitlines()
        self.assertEqual(canonicalize_rfc8785(json.loads(raw_lines[0])), raw_lines[0])
        self.assertEqual(AuditVerifier().verify(self.writer.events).state, VerificationState.VALID)

    def test_production_hashes_match_the_p0_fixed_vector(self) -> None:
        vector_path = Path(__file__).resolve().parents[2] / "contracts" / "audit" / "p0_checkpoint_vector.v1.json"
        vector = json.loads(vector_path.read_text(encoding="utf-8"))
        self.assertEqual(payload_hash(vector["payload"]), vector["payload_hash"])
        self.assertEqual(
            event_hash(vector["event_seq"], vector["previous_event_hash"], vector["payload_hash"]),
            vector["event_hash"],
        )
        self.assertEqual(
            checkpoint_hash(vector["checkpoint_without_hash_or_signature"]),
            vector["checkpoint_hash"],
        )

    def test_concurrent_appends_preserve_one_sequence_and_chain(self) -> None:
        with ThreadPoolExecutor(max_workers=8) as executor:
            list(executor.map(lambda index: self.writer.append("FLOW_OBSERVED", {"flow_id": str(index)}), range(32)))
        self.assertEqual([event.event_seq for event in self.writer.events], list(range(1, 33)))
        self.assertEqual(AuditVerifier().verify(self.writer.events).state, VerificationState.VALID)

    def test_edit_and_reorder_report_exact_broken_sequence(self) -> None:
        self.writer.append("FLOW_OBSERVED", {"flow_id": "f-1"})
        self.writer.append("POLICY_DECISION", {"decision_id": "d-1"})
        events = list(self.writer.events)
        tampered = events[1].to_dict()
        tampered["payload"] = {"decision_id": "d-1", "action": "ALLOW"}
        events[1] = type(events[1]).from_dict(tampered)
        result = AuditVerifier().verify(events)
        self.assertEqual(result.state, VerificationState.BROKEN_AT_N)
        self.assertEqual(result.broken_at_seq, 2)
        reordered = AuditVerifier().verify(tuple(reversed(self.writer.events)))
        self.assertEqual(reordered.state, VerificationState.BROKEN_AT_N)
        self.assertEqual(reordered.broken_at_seq, 1)
        metadata_tamper = self.writer.events[0].to_dict()
        metadata_tamper["event_type"] = "ENFORCEMENT_RESULT"
        metadata_result = AuditVerifier().verify((type(events[0]).from_dict(metadata_tamper),))
        self.assertEqual(metadata_result.state, VerificationState.BROKEN_AT_N)

    def test_insertion_and_deletion_report_exact_divergence(self) -> None:
        """T-AUD-001: a valid-looking extra/missing record cannot be hidden."""
        first = self.writer.append("FLOW_OBSERVED", {"flow_id": "f-1"})
        second = self.writer.append("POLICY_DECISION", {"decision_id": "d-1"})
        third = self.writer.append("ENFORCEMENT_RESULT", {"action_id": "a-1"})

        # Repeating a structurally valid signed-in-chain event in the middle
        # changes the expected sequence at the first inserted position.
        inserted = AuditVerifier().verify((first, second, second, third))
        self.assertEqual(inserted.state, VerificationState.BROKEN_AT_N)
        self.assertEqual(inserted.broken_at_seq, 3)

        # Removing a middle event leaves the retained event's sequence and
        # predecessor hash inconsistent at the exact deletion boundary.
        deleted = AuditVerifier().verify((first, third))
        self.assertEqual(deleted.state, VerificationState.BROKEN_AT_N)
        self.assertEqual(deleted.broken_at_seq, 2)

    def test_partial_final_record_is_not_silently_accepted(self) -> None:
        self.writer.append("FLOW_OBSERVED", {"flow_id": "f-1"})
        with self.log_path.open("ab") as stream:
            stream.write(b'{"schema_name":"AuditEventV1"')
        with self.assertRaises(PartialAuditRecordError):
            AuditWriter("replay-node", "golden-log", self.log_path)
        self.assertEqual(
            AuditVerifier().verify_log(self.log_path).state,
            VerificationState.PARTIAL_FINAL_RECORD,
        )

    def test_checkpoint_detects_tail_truncation_and_unanchored_tail(self) -> None:
        first = self.writer.append("FLOW_OBSERVED", {"flow_id": "f-1"})
        key_path = self.root / "host-checkpoint-key.pem"
        generate_ed25519_private_key(key_path)
        receiver = CheckpointReceiver(
            {"sha256:lab-client": ("replay-node", "golden-log")},
            key_path,
            "host-test-key-1",
            self.root / "host-checkpoints.jsonl",
        )
        first_checkpoint = receiver.accept(
            "sha256:lab-client",
            CheckpointSubmission("replay-node", "golden-log", first.event_seq, first.event_hash, "0" * 64),
            received_at_utc=datetime(2026, 7, 27, tzinfo=UTC),
        )
        second = self.writer.append("POLICY_DECISION", {"decision_id": "d-1"})
        checkpoint = receiver.accept(
            "sha256:lab-client",
            CheckpointSubmission(
                "replay-node", "golden-log", second.event_seq, second.event_hash, first_checkpoint.checkpoint_hash
            ),
            received_at_utc=datetime(2026, 7, 27, tzinfo=UTC),
        )
        verifier = AuditVerifier(public_key_raw_hex(key_path))
        self.assertEqual(verifier.verify(self.writer.events, checkpoint).state, VerificationState.VALID)
        self.writer.append("ENFORCEMENT_RESULT", {"action_id": "a-1"})
        self.assertEqual(verifier.verify(self.writer.events, checkpoint).state, VerificationState.UNANCHORED_TAIL)
        self.assertEqual(verifier.verify((first,), checkpoint).state, VerificationState.STALE_CHECKPOINT)

    def test_signature_tamper_is_rejected(self) -> None:
        first = self.writer.append("FLOW_OBSERVED", {"flow_id": "f-1"})
        checkpoint, public_key = self._checkpoint_for(first)
        bad = checkpoint.to_dict()
        bad["signature_hex"] = "00" + bad["signature_hex"][2:]
        result = AuditVerifier(public_key).verify(self.writer.events, SignedCheckpointV1.from_dict(bad))
        self.assertEqual(result.state, VerificationState.INVALID_SIGNATURE)

    def test_receiver_enrolment_rollback_and_prior_linkage(self) -> None:
        first = self.writer.append("FLOW_OBSERVED", {"flow_id": "f-1"})
        key_path = self.root / "host-checkpoint-key.pem"
        generate_ed25519_private_key(key_path)
        receiver = CheckpointReceiver(
            {"sha256:lab-client": ("replay-node", "golden-log")},
            key_path,
            "host-test-key-1",
            self.root / "host-checkpoints.jsonl",
        )
        initial = receiver.accept(
            "sha256:lab-client",
            CheckpointSubmission("replay-node", "golden-log", first.event_seq, first.event_hash, "0" * 64),
            received_at_utc=datetime(2026, 7, 27, tzinfo=UTC),
        )
        self.assertEqual(AuditVerifier(public_key_raw_hex(key_path)).verify(self.writer.events, initial).state, VerificationState.VALID)
        # A fresh receiver reconstructs only a signed, correctly linked head.
        CheckpointReceiver(
            {"sha256:lab-client": ("replay-node", "golden-log")},
            key_path,
            "host-test-key-1",
            self.root / "host-checkpoints.jsonl",
        )
        with self.assertRaisesRegex(CheckpointRejectedError, "ROLLBACK_REJECTED"):
            receiver.accept("sha256:lab-client", CheckpointSubmission("replay-node", "golden-log", 1, first.event_hash, "0" * 64))
        with self.assertRaisesRegex(CheckpointRejectedError, "WRONG_PRIOR_CHECKPOINT"):
            receiver.accept("sha256:lab-client", CheckpointSubmission("replay-node", "golden-log", 2, first.event_hash, "f" * 64))
        with self.assertRaisesRegex(CheckpointRejectedError, "UNAUTHORIZED"):
            receiver.accept("sha256:not-enrolled", CheckpointSubmission("replay-node", "golden-log", 2, first.event_hash, initial.checkpoint_hash))

    def _checkpoint_for(self, event: object) -> tuple[SignedCheckpointV1, str]:
        typed_event = event
        key_path = self.root / "host-checkpoint-key.pem"
        generate_ed25519_private_key(key_path)
        receiver = CheckpointReceiver(
            {"sha256:lab-client": ("replay-node", "golden-log")},
            key_path,
            "host-test-key-1",
            self.root / "host-checkpoints.jsonl",
        )
        checkpoint = receiver.accept(
            "sha256:lab-client",
            CheckpointSubmission("replay-node", "golden-log", typed_event.event_seq, typed_event.event_hash, "0" * 64),
            received_at_utc=datetime(2026, 7, 27, tzinfo=UTC),
        )
        return checkpoint, public_key_raw_hex(key_path)


if __name__ == "__main__":
    unittest.main()
