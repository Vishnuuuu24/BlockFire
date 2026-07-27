# ADR-001 — Product and Claim Boundary

**Status:** ACCEPTED  
**Decision class:** D2
**Sources:** SRC-ZT-001, SRC-ZT-003, SRC-DATA-009, SRC-DATA-010

## Context

The original plan used phrases such as next-generation firewall, zero-day detection, Zero Trust, and tamper-evident blockchain logging. A hackathon prototype can demonstrate parts of these ideas but cannot honestly inherit production guarantees from the names.

## Decision

BlockFire is described as:

> An AI-assisted network policy and enforcement lab prototype that maps selected NIST SP 800-207 logical roles and principles, with reproducible flow evidence and tamper-evident audit checkpoints.

The core demo may claim only what the claims ledger marks accepted. Held-out families are an unseen-family/OOD proxy, not proof of real zero-day detection. A local hash chain is not called immutable.

## Consequences

- Stronger credibility with technical judges.
- Limitations remain visible in UI and reports.
- Production, compliance, and real-zero-day claims require separate evidence.
