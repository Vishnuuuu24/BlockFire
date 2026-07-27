# ADR-005 — Zero Trust Evidence and Asset-Risk Separation

**Status:** ACCEPTED  
**Decision class:** D2
**Sources:** SRC-ZT-001, SRC-ZT-002, SRC-ZT-003, SRC-ZT-004

## Context

The original trust score increased with asset criticality, implying that more critical destinations were more trustworthy.

## Decision

Keep three separate groups:

- subject/device/context confidence and risk;
- threat evidence from traffic models;
- resource criticality and potential impact.

The policy engine combines them without collapsing the inputs into a universal “trust score.” The UI displays the evidence dimensions, freshness, and reason codes separately. Static Mininet identity/device registries are labeled simulated.

## Consequences

The prototype aligns more closely with NIST Zero Trust concepts and avoids treating value as trust.
