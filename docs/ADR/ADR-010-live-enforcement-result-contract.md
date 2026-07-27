# ADR-010 — Live Enforcement Result Contract

**Status:** ACCEPTED  
**Decision class:** D1  
**Affected phase:** P2  
**Affected requirements:** FR-012, FR-013, NFR-002, NFR-005, NFR-008

## Context

`EnforcementResultV1` is intentionally a P1 replay contract. Its only
backend is `NULL`, and its only allowed applied/verified states are
`NOT_APPLIED` and `NOT_VERIFIED`. It cannot truthfully record a P2 OpenFlow
operation that was applied, barrier-acknowledged, and validated by a network
probe. Reinterpreting its enums would break the frozen P1 schema.

## Proposal

Introduce `EnforcementResultV2` as a separate, versioned live-lab record. It
retains the common record identity fields and the existing OVS metadata, while
adding only the live semantics required for P2:

- backend `OVS_OPENFLOW13`;
- requested, applied, failed, revoked, and expired action states;
- independently recorded barrier and probe verification states;
- exact ownership ID, OpenFlow table/priority/cookie/meter, idempotency key,
  expiry timestamp, and a non-secret error code;
- explicit action effect timing using monotonic-clock durations, with UTC
  timestamps retained for correlation. The record stores durations such as
  decision-to-barrier and barrier-to-probe milliseconds, never raw monotonic
  timestamps because those are process-local.
- explicit valid state combinations: a failed/not-applied action cannot be
  probe-verified; a revoked or expired action records successful scoped
  rollback evidence before it can be verified.

`EnforcementResultV1` remains unchanged and is used only by replay. The audit
writer accepts either typed record as a payload; readers select by schema
name/version and never coerce V2 to V1. The V2 schema, valid/invalid fixtures,
and migration/refusal tests are produced before a live claim is made.

## Alternatives considered

1. Extend V1 enums in place — rejected: schema semantics would change behind
   P1 evidence and compatibility guarantees.
2. Keep a P2-only untyped dictionary — rejected: violates R-04.
3. Reuse `NullEnforcer` and call the requested action live — rejected: would
   make a false applied/verified claim.

## Validation and rollback

P2 must prove V1 replay fixtures remain valid, V2 rejects invalid
apply/probe/rollback state combinations, and T-NET-002 through T-NET-005
record barrier and probe evidence. If V2 fails its validation, P2 remains
replay-only and any BlockFire-owned OVS objects are revoked using the scoped
cleanup path; V1 needs no rollback.

## Approval

Owner accepted this ADR on 2026-07-27. P2 may implement and validate the V2
record, but no live action is marked `VERIFIED` until its own barrier, probe,
rollback, and evidence-bundle tests pass.
