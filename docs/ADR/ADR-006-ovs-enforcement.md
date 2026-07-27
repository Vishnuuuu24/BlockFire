# ADR-006 — OVS/OpenFlow Enforcement Point

**Status:** ACCEPTED  
**Decision class:** D2
**Sources:** SRC-NET-007, SRC-NET-008, SRC-NET-009, SRC-NET-010

## Context

The original plan inserted host `iptables FORWARD` rules even though destination traffic uses local input paths and quarantine requires switching/topology control.

## Decision

- OVS zone boundaries are the sole core-release policy-enforcement point.
- OpenFlow 1.3 is configured explicitly; every `ovs-ofctl` invocation uses `-O OpenFlow13`.
- `sw-core` is the canonical, manifest-owned name of the core enforcement
  bridge. Earlier `s_core` wording was a pre-freeze proposal and is
  superseded; no P2 component may target it as an alias.
- Reference pipeline: table 0 safety/control allowances, table 10 dynamic mitigation, table 20 baseline forwarding. Exact topology support is verified during P0.
- Safety priorities are reserved above dynamic priorities; table misses go forward to the next table and the baseline table owns ordinary forwarding.
- BlockFire flow cookies use one reserved 32-bit namespace prefix plus a 32-bit action ID. Meter/group IDs, mirror names, monitor/quarantine ports, and tables have separately reserved project namespaces.
- BLOCK uses drop flows; RATE_LIMIT uses a verified meter; QUARANTINE uses source isolation/redirect and remains disabled until verified.
- Flow modifications are acknowledged with an OpenFlow barrier and validated with network probes.
- Cleanup inventories and removes only project-owned flows, meters, groups, mirrors, and ports; foreign-object snapshots must match before and after.
- All actions have TTL, idempotency, exact ownership, rollback, and audit events.

## Consequences

Enforcement occurs where traffic actually traverses, cleanup is scoped, and action semantics are testable.
