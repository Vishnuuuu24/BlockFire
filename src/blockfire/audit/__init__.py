"""P1 tamper-evident audit chain and host checkpoint receiver.

The records in this package intentionally remain separate from detection,
context, policy, and enforcement contracts.  They preserve those records as
payload evidence instead of reinterpreting them as audit state.
"""

from .chain import (
    AuditEventV1,
    AuditVerificationResult,
    AuditVerifier,
    AuditWriter,
    AuditWriteError,
    PartialAuditRecordError,
    SignedCheckpointV1,
    VerificationState,
    canonicalize_rfc8785,
)
from .receiver import (
    CheckpointReceiver,
    CheckpointRejectedError,
    CheckpointSubmission,
    generate_ed25519_private_key,
    public_key_raw_hex,
)

__all__ = [
    "AuditEventV1",
    "AuditVerificationResult",
    "AuditVerifier",
    "AuditWriter",
    "AuditWriteError",
    "CheckpointReceiver",
    "CheckpointRejectedError",
    "CheckpointSubmission",
    "PartialAuditRecordError",
    "SignedCheckpointV1",
    "VerificationState",
    "canonicalize_rfc8785",
    "generate_ed25519_private_key",
    "public_key_raw_hex",
]
