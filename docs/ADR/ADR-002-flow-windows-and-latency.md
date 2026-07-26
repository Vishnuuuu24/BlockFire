# ADR-002 — Flow Direction, Windows, and Latency

**Status:** PROPOSED  
**Decision class:** D2
**Sources:** SRC-DATA-004, SRC-NET-005, SRC-NET-006

## Context

The original plan simultaneously specified a five-second window, a one-second stride, a sub-one-second window, and packet-to-rule latency below 250 ms.

## Decision

- Bidirectional flows retain originator/responder direction.
- Emit one snapshot per second using up to five seconds of rolling evidence.
- Measure:
  - packet-to-first-emission;
  - emission-to-decision;
  - decision-to-OpenFlow barrier reply;
  - barrier-reply-to-effective probe result;
  - attack-onset-to-mitigation.
- Performance thresholds remain provisional until the reference environment is measured.
- An optional sub-second signature/counter fast path may exist but is reported separately from the ML path.

## Consequences

Latency claims become reproducible and no longer contradict feature windows.
