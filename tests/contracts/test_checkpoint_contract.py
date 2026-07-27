"""P0 fixed-vector checks for ADR-007; this is not a checkpoint receiver."""

from __future__ import annotations

import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
VECTOR_PATH = ROOT / "contracts" / "audit" / "p0_checkpoint_vector.v1.json"
ZERO_HASH = "0" * 64
SPKI_ED25519_PREFIX = bytes.fromhex("302a300506032b6570032100")


def jcs_vector_only(value: object) -> bytes:
    """Recompute this scalar-only fixture using ECMAScript-compatible JSON forms.

    Production canonicalization must use a full RFC 8785 implementation. The
    fixture intentionally contains only strings, arrays, objects, and integer
    values, so Python's ordered compact representation is independently exact.
    """

    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")


def tagged_hash(tag: str, *parts: bytes) -> str:
    digest = hashlib.sha256()
    digest.update(tag.encode("ascii"))
    digest.update(b"\x00")
    for part in parts:
        digest.update(part)
    return digest.hexdigest()


class CheckpointReceiverContract:
    """In-memory P0 acceptance profile for receiver authorization/linkage."""

    def __init__(self, allowed: dict[str, tuple[str, str]]) -> None:
        self._allowed = allowed
        self._heads: dict[tuple[str, str], tuple[int, str]] = {}

    def accept(self, fingerprint: str, checkpoint: dict[str, object]) -> str:
        node_log = (str(checkpoint["node_id"]), str(checkpoint["log_id"]))
        if self._allowed.get(fingerprint) != node_log:
            return "UNAUTHORIZED"
        sequence = int(checkpoint["last_event_seq"])
        prior = str(checkpoint["previous_checkpoint_hash"])
        previous = self._heads.get(node_log)
        if previous is None:
            if sequence < 1 or prior != ZERO_HASH:
                return "BAD_INITIAL_LINKAGE"
        elif sequence <= previous[0]:
            return "ROLLBACK_REJECTED"
        elif prior != previous[1]:
            return "WRONG_PRIOR_CHECKPOINT"
        self._heads[node_log] = (sequence, str(checkpoint["checkpoint_hash"]))
        return "ACCEPTED"


class CheckpointContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.vector = json.loads(VECTOR_PATH.read_text(encoding="utf-8"))

    def test_fixed_jcs_hash_and_event_vector(self) -> None:
        vector = self.vector
        payload = jcs_vector_only(vector["payload"])
        self.assertEqual(payload.decode("utf-8"), vector["payload_jcs"])
        self.assertEqual(tagged_hash("BlockFirePayloadV1", payload), vector["payload_hash"])
        event_hash = tagged_hash(
            "BlockFireEventV1",
            int(vector["event_seq"]).to_bytes(8, "big", signed=False),
            bytes.fromhex(vector["previous_event_hash"]),
            bytes.fromhex(vector["payload_hash"]),
        )
        self.assertEqual(event_hash, vector["event_hash"])
        checkpoint_bytes = jcs_vector_only(vector["checkpoint_without_hash_or_signature"])
        self.assertEqual(checkpoint_bytes.decode("utf-8"), vector["checkpoint_without_hash_or_signature_jcs"])
        self.assertEqual(
            tagged_hash("BlockFireCheckpointHashV1", checkpoint_bytes), vector["checkpoint_hash"]
        )

    def test_ed25519_signature_verifies_with_independent_openssl(self) -> None:
        vector = self.vector
        message = b"BlockFireCheckpointSignatureV1\x00" + bytes.fromhex(vector["checkpoint_hash"])
        public_der = SPKI_ED25519_PREFIX + bytes.fromhex(vector["public_key_raw_hex"])
        with tempfile.TemporaryDirectory() as temporary_directory:
            temporary = Path(temporary_directory)
            public_key = temporary / "public.der"
            signature = temporary / "signature.bin"
            message_path = temporary / "message.bin"
            public_key.write_bytes(public_der)
            signature.write_bytes(bytes.fromhex(vector["signature_hex"]))
            message_path.write_bytes(message)
            verified = subprocess.run(
                [
                    "openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(public_key),
                    "-keyform", "DER", "-rawin", "-in", str(message_path), "-sigfile", str(signature),
                ],
                check=False,
                capture_output=True,
                text=True,
            )
        self.assertEqual(verified.returncode, 0, verified.stderr)

    def test_tampered_signature_is_rejected_by_independent_openssl(self) -> None:
        vector = self.vector
        message = b"BlockFireCheckpointSignatureV1\x00" + bytes.fromhex(vector["checkpoint_hash"])
        public_der = SPKI_ED25519_PREFIX + bytes.fromhex(vector["public_key_raw_hex"])
        tampered_signature = bytearray(bytes.fromhex(vector["signature_hex"]))
        tampered_signature[-1] ^= 1
        with tempfile.TemporaryDirectory() as temporary_directory:
            temporary = Path(temporary_directory)
            public_key = temporary / "public.der"
            signature = temporary / "signature.bin"
            message_path = temporary / "message.bin"
            public_key.write_bytes(public_der)
            signature.write_bytes(tampered_signature)
            message_path.write_bytes(message)
            verified = subprocess.run(
                [
                    "openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(public_key),
                    "-keyform", "DER", "-rawin", "-in", str(message_path), "-sigfile", str(signature),
                ],
                check=False,
                capture_output=True,
                text=True,
            )
        self.assertNotEqual(verified.returncode, 0, verified.stdout)

    def test_receiver_authorization_rollback_and_linkage_contract(self) -> None:
        vector = self.vector
        base = dict(vector["checkpoint_without_hash_or_signature"])
        checkpoint = {**base, "checkpoint_hash": vector["checkpoint_hash"]}
        receiver = CheckpointReceiverContract(
            {vector["authorized_client_fingerprint"]: (vector["authorized_node_id"], vector["authorized_log_id"])}
        )
        self.assertEqual(receiver.accept(vector["authorized_client_fingerprint"], checkpoint), "ACCEPTED")
        self.assertEqual(receiver.accept("sha256:not-enrolled", checkpoint), "UNAUTHORIZED")
        self.assertEqual(receiver.accept(vector["authorized_client_fingerprint"], checkpoint), "ROLLBACK_REJECTED")
        next_checkpoint = {**checkpoint, "last_event_seq": 2, "previous_checkpoint_hash": "f" * 64}
        self.assertEqual(receiver.accept(vector["authorized_client_fingerprint"], next_checkpoint), "WRONG_PRIOR_CHECKPOINT")


if __name__ == "__main__":
    unittest.main()
