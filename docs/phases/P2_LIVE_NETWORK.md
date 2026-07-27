# P2 — Safe Live Network and Enforcement

**Entry:** P1 accepted and reference Linux runtime available

## Objective

Replace replay source and null enforcement with isolated Mininet/OVS paths while preserving contracts.

## Work

- P2-W01 Generate the deterministic minimal role-complete topology and the optional 12-protected-plus-3-external scale profile from one manifest schema.
- P2-W02 Implement preflight, rules of engagement, kill switch, and cleanup verification.
- P2-W03 Configure one OVS IPv4 clone-to-monitor capture point (documented OpenFlow alternative to a SPAN mirror), expose capture-loss counters, and reconcile OVS-flow/interface/libpcap counts with replay extraction.
- P2-W04 Build bounded benign scenarios.
- P2-W05 Build allowlisted, rate-capped attack scenarios with precise ground truth.
- P2-W06 Implement OVS enforcer with explicit OpenFlow version, tables, cookies, reserved meter/group/name namespaces, barriers, TTL, and rollback.
- P2-W07 Verify ALLOW and BLOCK.
- P2-W08 Verify RATE_LIMIT using measured throughput.
- P2-W09 Implement optional QUARANTINE only after isolation and recovery semantics pass.
- P2-W10 Record latency stages and degraded-state behavior.

## Exit scenario

Start the lab, verify the expected connectivity matrix, launch a bounded scenario, observe mirrored flows, and pass distinct ALLOW, BLOCK, and RATE_LIMIT tests. Revoke/expire each action, restore baseline, and prove management/ARP traffic plus foreign flows, meters, groups, mirrors, and ports remain intact. QUARANTINE is a separate optional gate.
