# ADR-009 — Safe Control API and Demo Mutation

**Status:** ACCEPTED  
**Decision class:** D2
**Sources:** SRC-API-001, SRC-API-002, SRC-API-003, SRC-API-004, SRC-API-005

## Context

The original plan deferred authentication while exposing endpoints that start attack scenarios and corrupt a log copy.

## Decision

- Bind to loopback by default.
- Control operations require explicit demo mode and authorization.
- Scenario start accepts an allowlisted `scenario_id` and logical target ID only.
- Server-side manifests map targets; no arbitrary command, address, URL, tool flag, or shell string is accepted.
- Rate, duration, and concurrency caps are mandatory.
- Tamper demo copies a fixture/evidence bundle to a disposable directory and never accepts an arbitrary path.
- All control attempts are audited.

## Consequences

The dashboard remains demonstrable without exposing an unauthenticated attack launcher or filesystem mutation primitive.
