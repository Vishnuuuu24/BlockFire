"""Host-owned Ed25519 checkpoint receiver for the P1 replay slice.

The transport adapter must authenticate mTLS before calling ``accept`` and
provide the client certificate fingerprint.  This module deliberately has no
network listener, so it cannot accidentally bind outside the lab interface.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import os
from pathlib import Path
import subprocess
import tempfile
import threading
from typing import Mapping

from .chain import (
    ZERO_HASH,
    AuditWriteError,
    SignedCheckpointV1,
    _append_jsonl_fsync,
    _require_hash,
    canonicalize_rfc8785,
    checkpoint_hash,
    signature_message,
    utc_timestamp,
)


_ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")


class CheckpointRejectedError(AuditWriteError):
    """A client is not enrolled or attempted rollback/linkage violation."""


@dataclass(frozen=True, slots=True)
class CheckpointSubmission:
    node_id: str
    log_id: str
    last_event_seq: int
    last_event_hash: str
    previous_checkpoint_hash: str


def generate_ed25519_private_key(path: Path) -> None:
    """Generate a host-local PEM key with owner-only permissions."""

    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists():
        raise AuditWriteError("refusing to overwrite an existing checkpoint signing key")
    subprocess.run(
        ["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(destination)],
        check=True,
        capture_output=True,
    )
    os.chmod(destination, 0o600)


def public_key_raw_hex(private_key_path: Path) -> str:
    _require_owner_only_key(Path(private_key_path))
    exported = subprocess.run(
        ["openssl", "pkey", "-in", str(private_key_path), "-pubout", "-outform", "DER"],
        check=True,
        capture_output=True,
    ).stdout
    if not exported.startswith(_ED25519_SPKI_PREFIX) or len(exported) != len(_ED25519_SPKI_PREFIX) + 32:
        raise AuditWriteError("checkpoint key is not a raw Ed25519 key")
    return exported[-32:].hex()


def sign_ed25519(private_key_path: Path, message: bytes) -> bytes:
    _require_owner_only_key(Path(private_key_path))
    with tempfile.TemporaryDirectory(prefix="blockfire-audit-") as temporary_directory:
        message_path = Path(temporary_directory) / "message.bin"
        message_path.write_bytes(message)
        signed = subprocess.run(
            ["openssl", "pkeyutl", "-sign", "-inkey", str(private_key_path), "-rawin", "-in", str(message_path)],
            check=True,
            capture_output=True,
        ).stdout
    if len(signed) != 64:
        raise AuditWriteError("OpenSSL did not produce a raw Ed25519 signature")
    return signed


def verify_ed25519_signature(public_key_raw_hex: str, signature: bytes, message: bytes) -> bool:
    _require_hash(public_key_raw_hex, "public_key_raw_hex")
    if len(signature) != 64:
        return False
    with tempfile.TemporaryDirectory(prefix="blockfire-audit-") as temporary_directory:
        temporary = Path(temporary_directory)
        public_path = temporary / "public.der"
        signature_path = temporary / "signature.bin"
        message_path = temporary / "message.bin"
        public_path.write_bytes(_ED25519_SPKI_PREFIX + bytes.fromhex(public_key_raw_hex))
        signature_path.write_bytes(signature)
        message_path.write_bytes(message)
        verified = subprocess.run(
            [
                "openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(public_path),
                "-keyform", "DER", "-rawin", "-in", str(message_path), "-sigfile", str(signature_path),
            ],
            check=False,
            capture_output=True,
        )
    return verified.returncode == 0


class CheckpointReceiver:
    """Stateful host-side checkpoint authority with fsync-backed acceptance."""

    def __init__(
        self,
        enrolments: Mapping[str, tuple[str, str]],
        private_key_path: Path,
        signer_key_id: str,
        storage_path: Path,
    ) -> None:
        if not signer_key_id:
            raise AuditWriteError("signer_key_id is required")
        self._enrolments = dict(enrolments)
        self.private_key_path = Path(private_key_path)
        self.signer_key_id = signer_key_id
        self.storage_path = Path(storage_path)
        self._lock = threading.Lock()
        _require_owner_only_key(self.private_key_path)
        self._heads = self._load_heads()

    def accept(
        self,
        client_fingerprint: str,
        submission: CheckpointSubmission,
        *,
        received_at_utc: datetime | None = None,
    ) -> SignedCheckpointV1:
        node_log = (submission.node_id, submission.log_id)
        if self._enrolments.get(client_fingerprint) != node_log:
            raise CheckpointRejectedError("UNAUTHORIZED")
        _require_hash(submission.last_event_hash, "last_event_hash")
        _require_hash(submission.previous_checkpoint_hash, "previous_checkpoint_hash")
        if not 1 <= submission.last_event_seq <= (2**64 - 1):
            raise CheckpointRejectedError("INVALID_SEQUENCE")
        with self._lock:
            head = self._heads.get(node_log)
            if head is None:
                if submission.previous_checkpoint_hash != ZERO_HASH:
                    raise CheckpointRejectedError("BAD_INITIAL_LINKAGE")
            elif submission.last_event_seq <= head.last_event_seq:
                raise CheckpointRejectedError("ROLLBACK_REJECTED")
            elif submission.previous_checkpoint_hash != head.checkpoint_hash:
                raise CheckpointRejectedError("WRONG_PRIOR_CHECKPOINT")
            unsigned = {
                "schema_name": "SignedCheckpointV1",
                "schema_version": "1.0.0",
                "node_id": submission.node_id,
                "log_id": submission.log_id,
                "last_event_seq": submission.last_event_seq,
                "last_event_hash": submission.last_event_hash,
                "previous_checkpoint_hash": submission.previous_checkpoint_hash,
                "receiver_created_at_utc": utc_timestamp(received_at_utc),
                "algorithms": {"canonicalization": "RFC8785", "hash": "SHA-256", "signature": "Ed25519"},
                "signer_key_id": self.signer_key_id,
            }
            current_hash = checkpoint_hash(unsigned)
            signature = sign_ed25519(self.private_key_path, signature_message(current_hash)).hex()
            checkpoint = SignedCheckpointV1(
                **unsigned, checkpoint_hash=current_hash, signature_hex=signature
            )
            _append_jsonl_fsync(self.storage_path, checkpoint.to_dict())
            self._heads[node_log] = checkpoint
            return checkpoint

    def _load_heads(self) -> dict[tuple[str, str], SignedCheckpointV1]:
        if not self.storage_path.exists():
            return {}
        raw = self.storage_path.read_bytes()
        if raw and not raw.endswith(b"\n"):
            raise PartialReceiverRecordError("checkpoint receiver log ends with a partial record")
        heads: dict[tuple[str, str], SignedCheckpointV1] = {}
        receiver_public_key = public_key_raw_hex(self.private_key_path)
        for index, line in enumerate(raw.splitlines(), start=1):
            if not line:
                raise PartialReceiverRecordError(f"blank checkpoint record at line {index}")
            try:
                import json

                parsed = json.loads(line)
            except json.JSONDecodeError as exc:
                raise PartialReceiverRecordError(f"invalid checkpoint record at line {index}") from exc
            if canonicalize_rfc8785(parsed) != line:
                raise PartialReceiverRecordError(f"non-canonical checkpoint record at line {index}")
            checkpoint = SignedCheckpointV1.from_dict(parsed)
            if checkpoint_hash(checkpoint.unsigned_dict()) != checkpoint.checkpoint_hash:
                raise PartialReceiverRecordError(f"checkpoint hash mismatch at line {index}")
            if not verify_ed25519_signature(
                receiver_public_key,
                bytes.fromhex(checkpoint.signature_hex),
                signature_message(checkpoint.checkpoint_hash),
            ):
                raise PartialReceiverRecordError(f"checkpoint signature mismatch at line {index}")
            prior = heads.get((checkpoint.node_id, checkpoint.log_id))
            if prior is None:
                if checkpoint.previous_checkpoint_hash != ZERO_HASH:
                    raise PartialReceiverRecordError(f"bad initial linkage at line {index}")
            elif checkpoint.last_event_seq <= prior.last_event_seq or checkpoint.previous_checkpoint_hash != prior.checkpoint_hash:
                raise PartialReceiverRecordError(f"invalid checkpoint linkage at line {index}")
            heads[(checkpoint.node_id, checkpoint.log_id)] = checkpoint
        return heads


class PartialReceiverRecordError(AuditWriteError):
    """Receiver state cannot be safely reconstructed from persistent storage."""


def _require_owner_only_key(path: Path) -> None:
    if not path.is_file():
        raise AuditWriteError("checkpoint signing key does not exist")
    if os.stat(path).st_mode & 0o077:
        raise AuditWriteError("checkpoint signing key must have owner-only permissions")
