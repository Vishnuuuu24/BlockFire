# Requirements

## Functional requirements

| ID | Requirement | Acceptance summary | Priority |
|---|---|---|---|
| FR-001 | Create a manifest-driven Mininet topology with DMZ, CORP, OPS, and EXT roles and at least one representative protected service, benign external client, and simulated attacker. | Minimal topology manifest, IP plan, pre-policy bring-up, and post-policy connectivity-matrix tests | Must |
| FR-002 | Run versioned benign and attack scenarios only inside the isolated lab. | Scenario manifest, safety preflight, kill switch, exact ground-truth events | Must |
| FR-003 | Capture mirrored traffic offline and live without changing schema semantics. | Same golden PCAP produces equivalent flow records in both paths | Must |
| FR-004 | Aggregate bidirectional flows into one-second emission snapshots over a five-second rolling context. | Golden packet test validates direction, counters, timing, and expiry | Must |
| FR-005 | Persist `FlowFeaturesV1` with 30 numeric features plus typed categorical metadata. | Schema test, unit/scale definitions, schema hash | Must |
| FR-006 | Produce a calibrated known-attack probability and class from a supervised detector. | Sealed-scenario metrics and calibration report | Must |
| FR-007 | Produce independent anomaly evidence from a model trained only on benign training captures. | Benign false-positive and unseen-family evaluation | Must |
| FR-008 | Produce a continuous access-context verdict from identity, device, behavior, and network evidence. | Every verdict identifies signal freshness and reason codes | Must |
| FR-009 | Keep asset criticality separate from trust/access context. | Contract and policy tests prove independent fields | Must |
| FR-010 | Select actions through a deterministic, versioned policy baseline. | Golden decision table and cost-based evaluation | Must |
| FR-011 | Admit a learned policy only after the learning-method gate passes. | ADR, action-dependent transition test or contextual-policy framing | Should |
| FR-012 | Apply policy at the inline OVS enforcement point. | Connectivity/rate/isolation effects verified and rollback confirmed | Must |
| FR-013 | Support ALLOW, BLOCK, and RATE_LIMIT with TTL, idempotency, ownership namespaces, and rollback. | Per-action and foreign-object-survival integration tests | Must |
| FR-014 | Append canonical audit events and publish signed chain checkpoints separately from mutable log storage. | Modification, insertion, deletion, reordering, signature, and truncation tests | Must |
| FR-015 | Expose read APIs and a live WebSocket feed for flows, evidence, decisions, enforcement, and audit state. | Contract tests and loopback-default binding | Must |
| FR-016 | Protect control, enforcement, and demo mutation operations. | Authn/authz tests, explicit demo mode, negative tests | Must |
| FR-017 | Show live operations, decision explanation, model/policy evidence, and audit integrity in the dashboard. | Projector-resolution E2E test and no console errors | Must |
| FR-018 | Reproduce evaluation from versioned inputs without editing source code. | One command creates a manifest and report bundle | Must |
| FR-019 | Preserve model, scaler/encoder, schema, threshold, and policy versions with every decision. | Artifact compatibility and mismatch-fail tests | Must |
| FR-020 | Provide replay mode that does not require Mininet privileges. | CI-safe end-to-end replay test | Must |
| FR-021 | Optionally support QUARANTINE using verified source isolation/redirect and recovery. | Dedicated isolation, management-remediation, and recovery tests | Should |
| FR-022 | Reproduce the parameterized 12-protected-plus-3-external scale profile when the reference Linux environment supports it reliably. | Scale-profile topology and connectivity test | Should |

## Non-functional requirements

| ID | Requirement | Acceptance summary |
|---|---|---|
| NFR-001 | Reproducibility | Seed, environment, code revision, data manifest, and command stored; statistical tolerances replace unjustified bitwise identity |
| NFR-002 | Performance definitions | Report window-emission-to-decision, decision-to-enforcement, time-to-first-decision, replay throughput, and dropped/degraded state separately |
| NFR-003 | Safety | Lab isolation, least privilege, management allowlist, owned-rule cleanup, kill switch, and verified baseline restoration |
| NFR-004 | Explainability | Preserve component evidence and reason codes; do not expose a single unexplained score |
| NFR-005 | Reliability | Bounded queues, explicit degraded state, graceful shutdown, rule revocation, partial-log recovery |
| NFR-006 | Traceability | Each requirement maps to phase, test, and evidence |
| NFR-007 | Portability | Replay runs on developer/CI environments; live networking is explicitly Linux/VM only |
| NFR-008 | Observability | Correlation IDs, queue depth, drops, decision/enforcement latency, active rules, and verifier state |
| NFR-009 | Claim integrity | Targets and measured results are visibly distinct; limitations accompany every headline metric |
| NFR-010 | Data governance | Provenance, license, checksum, permitted use, retention, and removal path are recorded |
| NFR-011 | Security | Loopback defaults, secrets outside Git, deny-by-default control authorization, input validation, and audit of control actions |
| NFR-012 | Maintainability | Typed contracts, central config, narrow module interfaces, ADR-controlled changes, and no hidden notebook-only production logic |

## Requirement interpretation

- `Must` gates the core release.
- `Should` is attempted after prerequisites and may be deferred with a decision record.
- Numeric performance and model targets are hypotheses until a baseline run establishes hardware- and data-specific values.
- No percentage-complete statement may be inferred directly from the count of requirements.
