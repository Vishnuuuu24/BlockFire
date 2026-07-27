# ADR-008 — Runtime and Stack Freeze

**Status:** ACCEPTED  
**Decision class:** D2
**Sources:** SRC-NET-001, SRC-NET-002, SRC-NET-003, SRC-NET-004, SRC-NET-013, SRC-NET-014, SRC-NET-015

## Context

The original plan froze versions before proving compatibility. Mininet requires Linux; Ryu is publicly marked unmaintained; OS-Ken 4.0 removed the `osken` and `osken-manager` CLI tools.

## Decision

- macOS supports docs, UI, replay, and model work.
- A Linux VM/host is authoritative for Mininet/OVS.
- Exact versions are frozen only after an environment smoke test.
- Direct, argument-vector-based `ovs-ofctl` control is the core default because the initial policy is proactive and bounded.
- An OS-Ken library controller is admitted only if P2 demonstrates a reactive event requirement that direct OpenFlow operations cannot satisfy cleanly.
- Ryu is not selected by default. If used as a compatibility fallback, it is pinned and documented as unmaintained.
- The control-path gate requires connectivity, cookie add/delete, barrier reply, meter behavior, expiry/rollback, and repeated stale-object cleanup.

## Consequences

The project avoids an unnecessary controller dependency while keeping a measured promotion path.
