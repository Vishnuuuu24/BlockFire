# Security Threat Model and Lab Safety

## Protected assets

- Host and campus/home network outside the lab
- Management/control channel
- Scenario controls and attack tools
- Enforcement rule store
- Model and policy artifacts
- Raw captures and labels
- Audit records and signed checkpoints
- API credentials
- Demo integrity and public claims

## Trust boundaries

1. Developer host ↔ Linux/Mininet VM
2. External Mininet zone ↔ protected zones
3. Mirrored traffic ↔ capture/scoring pipeline
4. Pipeline ↔ privileged OVS enforcer
5. API client ↔ control operations
6. Mutable log/database ↔ separately retained signed checkpoint
7. Model/dataset artifacts ↔ runtime loader

## Threat actors

- Accidental developer error
- Malicious simulated external host
- Compromised Mininet host
- Unauthorized local API caller
- Contributor with filesystem/database access
- Faulty or poisoned dataset/model
- Demo operator under time pressure

## Key threats and controls

| ID | Threat | Control | Verification |
|---|---|---|---|
| T-001 | Attack traffic escapes the lab | Host-only/NAT-restricted VM, no bridge to sensitive networks, preflight route check | Negative egress test |
| T-002 | BlockFire locks out management | Out-of-band/host-only management adapter, protected highest-priority safety rule, kill switch | Management remains reachable during all actions |
| T-003 | Cleanup deletes unrelated OVS objects | Reserved flow cookie plus meter/group/name namespaces; inventory before delete | Foreign flow/meter/group/mirror/port survival test |
| T-004 | Unauthenticated scenario start | Loopback default, bearer token, explicit demo mode, authorization | 401/403 negative tests |
| T-005 | Tamper demo corrupts evidence | Copy-on-demo sandbox path and read-only authoritative path | Hash and path assertion |
| T-006 | Model/schema substitution | Manifest hash and compatibility checks | Mismatch fails closed to deterministic policy |
| T-007 | Audit record modified/reordered | Canonical sequential hash-chain verification | Exact divergence tests |
| T-008 | Audit tail deleted or chain rebuilt | Signed checkpoint retained by the host receiver | Truncation/rewritten-head test |
| T-009 | Event omitted before logging | Correlate raw PCAP, pipeline counters, and sequence; disclose residual risk | Reconciliation report |
| T-010 | Queue overload hides decisions | Continue capture best-effort; record capture drops/write failure, degraded state, and queue/drop metrics | Saturation test |
| T-011 | Learned policy blocks everything | Safety overrides, deterministic fallback, benign-action distribution gate | Policy test suite |
| T-012 | Dataset leakage inflates metrics | Grouped pre-window split and sealed test manifest | Split-audit command |
| T-013 | Sensitive payload exposed | Flow metadata by default; restrict PCAP access and retention | Data inventory review |
| T-014 | Command injection through control API | Enumerated scenarios/actions; no arbitrary shell arguments | Fuzz/negative tests |

## Lab preflight

Before live attack or enforcement:

- verify VM network adapters and routes;
- verify no protected real subnet is reachable from attacker namespaces;
- abort if the scenario-facing adapter has NAT/bridging to a real network or any attacker namespace can route to a non-manifest destination;
- verify management path;
- snapshot current BlockFire and foreign OVS rules;
- snapshot meters, groups, mirrors, and project-named ports;
- run cleanup dry-run;
- verify kill switch;
- verify API demo token and bind address;
- record operator, environment, and scenario ID.

## Kill switch

The kill switch must:

1. stop traffic generators;
2. disable new decisions;
3. remove only manifest-recorded BlockFire flows, meters, groups, mirrors, and ports;
4. restore baseline OVS forwarding;
5. confirm expected connectivity;
6. checkpoint and close audit output.

## Zero Trust interpretation

BlockFire maps selected NIST SP 800-207 logical roles and principles:

- no implicit trust based only on network location;
- per-request/flow-window evaluation;
- identity/device/context evidence;
- least-privilege policy;
- a policy decision point and policy enforcement point;
- continuous telemetry and audit.

The seeded identity/device registries are simulated evidence sources and must be labeled as such. This is not a complete enterprise Zero Trust Architecture or a compliance claim.

## Audit claim boundary

The system can demonstrate detection of log changes relative to a trusted signed checkpoint. It cannot prove:

- an event existed if it was omitted before logging;
- independence when the same operator controls log and checkpoint keys;
- multi-party consensus before Fabric or another independent anchor exists.

## Residual risks

The prototype uses simulated context, shared-host virtualization, research datasets, and software enforcement. These limitations remain visible in the demo and evidence bundle.
