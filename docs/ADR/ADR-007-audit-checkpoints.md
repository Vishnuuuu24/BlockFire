# ADR-007 — Tamper-Evident Audit and External Checkpoints

**Status:** ACCEPTED  
**Decision class:** D2
**Sources:** SRC-AUD-001, SRC-AUD-002, SRC-AUD-003, SRC-AUD-010

## Context

A local chain can be recomputed or truncated by an attacker who controls the same storage. A database copy in the same trust domain does not fix this.

## Decision

- RFC 8785 canonical event bytes form a domain-separated sequential SHA-256 chain.
- Periodic checkpoints include schema version, node ID, log ID, last sequence, final event hash, receiver-assigned UTC timestamp, previous checkpoint hash, signer/key ID, and algorithms.
- Hash profile:
  - `payload_hash = SHA256(ASCII("BlockFirePayloadV1") || 0x00 || JCS(payload))`
  - `event_hash = SHA256(ASCII("BlockFireEventV1") || 0x00 || uint64_be(seq) || previous_event_hash_32 || payload_hash_32)`
  - `checkpoint_hash = SHA256(ASCII("BlockFireCheckpointHashV1") || 0x00 || JCS(checkpoint_without_hash_or_signature))`
  - `checkpoint_signature = Ed25519.Sign(private_key, ASCII("BlockFireCheckpointSignatureV1") || 0x00 || checkpoint_hash_32)`
- Genesis uses 32 zero bytes for both previous event hash and previous checkpoint hash. Later checkpoints carry the raw 32-byte prior `checkpoint_hash`, encoded as lowercase hex in JSON.
- Ed25519 means pure Ed25519 from RFC 8032, not Ed25519ctx or Ed25519ph. The public key is 32 raw bytes, the signature is 64 raw bytes, and JSON represents both as lowercase hex.
- The core external sink is a host-side checkpoint receiver bound only to the host-only management interface. Mutual TLS authenticates the submitting client; a pre-enrolment table binds its certificate fingerprint to the allowed node/log pair. The receiver rate-limits submissions, assigns its own timestamp, rejects non-monotonic sequence or prior-checkpoint linkage, signs accepted heads, appends them with `fsync`, and returns the signed checkpoint.
- The signing key is generated from the host OS CSPRNG, stored only on the host with owner-only permissions or an OS key store, and never enters the Mininet VM or Git. The release distributes the verifier’s 32-byte public key and key ID. Rotation is deferred unless required.
- P0 publishes one fixed JCS/payload/event/checkpoint/signature vector and verifies it with an independent implementation before this ADR is accepted.
- Verifier states include `VALID`, `BROKEN_AT_N`, `UNANCHORED_TAIL`, `STALE_CHECKPOINT`, and `INVALID_SIGNATURE`.
- Merkle batches and consistency proofs are deferred to P7 unless a new ADR promotes them.
- Fabric is an asynchronous optional adapter that anchors checkpoint hashes/ranges. It never blocks enforcement.

## Consequences

The demo can detect edits and truncation relative to a separately host-retained trusted head without claiming independent-party control, event truth/completeness, multi-organization independence, or immutability.
