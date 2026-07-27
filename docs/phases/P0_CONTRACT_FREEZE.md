# P0 — Contract and Evidence Freeze

**State:** IN PROGRESS

## Objective

Remove ambiguous claims and freeze the minimum contracts needed for independent implementation.

## Required authorities

For ordinary work, load the active P0 ledger row plus only its authority set:

| Work | Additional authorities |
|---|---|
| P0-W01 | `SOURCE_REGISTER.md`, B-001 |
| P0-W02 | `PRD.md`, ADR-001, claims ledger |
| P0-W03 | `REQUIREMENTS.md`, `TRACEABILITY.md`, `VALIDATION_PLAN.md`, `DEFINITION_OF_DONE.md` |
| P0-W04 | `DATA_SPEC.md`, `SCHEMA_CONTRACTS.md`, ADR-002, ADR-003 |
| P0-W05 | `ARCHITECTURE.md`, `SCHEMA_CONTRACTS.md`, ADR-005 |
| P0-W06 | `ARCHITECTURE.md`, `SECURITY_THREAT_MODEL.md`, `COMPUTE_POLICY.md`, ADR-006, ADR-009 |
| P0-W07 | `ARCHITECTURE.md`, ADR-007 |
| P0-W08 | `COMPUTE_POLICY.md`, ADR-008, B-002 |
| P0-W09 | `ARCHITECTURE.md`, ADR-006, ADR-008 |
| P0-W10 | `PROJECT_CONTROL.md`, `RULES.md` |
| P0-W11 | `PRD.md`, `DATA_SPEC.md`, `SECURITY_THREAT_MODEL.md` |

The owner loads the complete P0 authority set only for the final P0 acceptance review.

## Work

- P0-W01 Verify official challenge/year/problem-statement provenance.
- P0-W02 Approve PRD, scope, originality position, and claims boundary.
- P0-W03 Approve requirements and traceability structure.
- P0-W04 Approve schemas, direction, windows, units, and split policy.
- P0-W05 Approve Zero Trust and resource-risk separation.
- P0-W06 Approve OVS enforcement placement and safety contract.
- P0-W07 Approve audit threat model and external checkpoint path.
- P0-W08 Select and smoke-test Linux reference environment.
- P0-W09 Validate the direct-OVS control path and document the controller-promotion gate.
- P0-W10 Initialize/clone Git safely and bootstrap the P0 planning/contract verification harness.
- P0-W11 Freeze the reference topology, expected connectivity matrix, bounded scenario catalogue, identities/assets, and label mapping.

Execution order: after a recoverable backup, P0-W10 establishes the repository and verification targets; P0-W01, P0-W02, and P0-W11 freeze scope; P0-W03, P0-W04, P0-W05, and P0-W07 close planning and contract vectors; P0-W08, P0-W09, and P0-W06 close the privileged runtime and enforcement design; then the owner performs the P0 gate review.

## Acceptance contracts

Commands marked `make ...` do not exist at the planning snapshot. P0-W10 creates the harness, the responsible P0 item supplies its contract-only fixtures/vectors, and the command must exist and pass before P0 can be accepted. Replay CI belongs to P1.

| Work | Prerequisite | Command/procedure | Pass assertion | Fail/rollback | Evidence |
|---|---|---|---|---|---|
| P0-W01 | Organizer/team records | Save exact official statement URL/export and manually compare year, PS ID, owner, expected outcomes, required tech/data | Fields recorded or conservative reuse wording accepted | Do not claim SIH 2026 assignment | EV-P0-CONTRACT |
| P0-W02 | P0-W01 helpful | Review `PRD.md`, ADR-001, and every claims-ledger row; owner records explicit accept/reject transitions | Scope, demo narrative, and every permitted/prohibited claim agree | Reopen as an ADR/claim change proposal before any public wording changes | EV-P0-CONTRACT |
| P0-W03 | Draft suite | Run Markdown-link, requirement-ID, test-ID, evidence-ID, duplicate-authority, and contradiction checks excluding `docs/history/**` | T-PLAN-001 and T-PLAN-002 pass with zero P0 finding | Keep P0 open and log finding | EV-P0-CONTRACT |
| P0-W04 | P0-W10 and P0-W11 | Create contract-only Pydantic schemas plus valid/invalid golden fixtures; run `make contract-test` | Exact names/types/units/nullability/hash semantics pass | Reject schema change; no feature work | EV-P0-CONTRACT |
| P0-W05 | P0-W10 and P0-W11 | Create seeded identity/device/resource contract fixtures; run `make context-contract-test` | Context risk, freshness, missing evidence, asset criticality, precedence, and reason codes remain separable | Keep contract execution blocked and raise an ADR change proposal before altering policy scoring | EV-P0-CONTRACT |
| P0-W06 | P0-W08 and P0-W09 | Review the frozen bridge/table/priority/cookie/object namespaces, then execute T-P0-002 and the no-egress preflight | Only project-owned objects change; management, ARP, baseline, and foreign objects survive | Abort scenarios, invoke scoped kill switch, and raise an ADR change proposal before altering enforcement/API safety | EV-P0-CONTRACT, EV-P0-CTRL |
| P0-W07 | P0-W10 and draft cryptographic profile | Publish and independently recompute the fixed JCS/hash/signature vector; review host-receiver auth/key/trust boundary | T-P0-003 passes: bytes, hashes, signature, rollback rejection, authorization, and verifier states match ADR-007 | Reject vector/profile; do not build an anchoring adapter | EV-P0-CONTRACT |
| P0-W08 | Dedicated Linux VM | `lsb_release -ds`; `uname -r`; `python3 --version`; `mn --version`; `ovs-vsctl --version`; `sudo mn --switch ovsbr --test pingall` | Versions recorded and pingall passes | Stop VM lab; `sudo mn -c` only in the dedicated VM; record failure | EV-P0-ENV |
| P0-W09 | P0-W08 and P0-W10 | `make p0-control-smoke` runs baseline connectivity, exact cookie add/delete, barrier, meter, TTL/rollback, and 100 cleanup cycles | Zero stale owned objects and foreign snapshot unchanged | Run project cleanup/restore; promote a controller only for a recorded unmet reactive requirement, or keep blocked | EV-P0-CTRL |
| P0-W10 | Existing planning files backed up | Inspect empty remote; initialize locally or merge into a fresh clone without cloning over this directory; add ignore rules and P0-only `make docs-check`, `make contract-test`, `make context-contract-test`, `make scenario-contract-test`, and `make p0-control-smoke` targets | Planning files preserved, generated/data/secrets excluded, harmless harness discovery/docs check green | Restore backup; never force/reset/delete planning files | EV-P0-GIT |
| P0-W11 | P0-W01 helpful | Validate the manifest and safe scenario catalogue with `make scenario-contract-test` plus human review | T-P0-004 passes: minimal role-complete profile, optional 12-protected-plus-3-external scale profile, connectivity matrix, caps, labels, and kill switch accepted | Do not freeze features/scenarios | EV-P0-CONTRACT |

## Reference topology proposal

The manifest is configurable. The table is the optional scale profile; the Must gate may use fewer instances while retaining every zone, service role, one benign external client, and one simulated attacker:

| Zone | Hosts | Role |
|---|---|---|
| DMZ | `web1`, `web2`, `dns1` | Public web and DNS |
| CORP | `wks1`–`wks4`, `db1`, `fileserv` | Users and sensitive data |
| OPS | `scada1`, `iot1`, `iot2` | Critical operational assets |
| EXT | `att1`, `att2`, `ext1` | Two simulated attackers and benign external client |

This is 12 protected plus 3 external hosts. A raw pre-policy `pingall` proves topology wiring only. After policy activation, acceptance uses the service matrix. The minimal profile uses the same role and policy semantics, not a different architecture.

| Source | Destination/service | Baseline |
|---|---|---|
| `ext1`, `att1`, `att2` | DMZ HTTP/DNS only | ALLOW |
| Any EXT | CORP or OPS | DENY |
| CORP workstations | DMZ HTTP/DNS and approved CORP services | ALLOW |
| `web1` | `db1` database service | ALLOW |
| `wks1` simulated admin | OPS management service | ALLOW with context |
| Other CORP/DMZ | OPS management | DENY |
| Any unspecified cross-zone path | Any | DENY |
| Host-only management adapter/control channel | Manifest-listed endpoints only | Protected safety ALLOW |

Exact IPs, MACs, ports, switch/ofport mappings, and service ports are generated into the topology manifest and become P0 evidence.

## Safe scenario catalogue proposal

All generators accept only logical target IDs, seed, bounded rate, and bounded duration:

| Scenario | Safe emulation | Ground truth |
|---|---|---|
| `S-BENIGN-MIXED` | HTTP/DNS/dummy login/file/DB activity | Benign service events |
| `S-RECON-PORTSCAN` | Bounded connect/SYN scan over a declared port list | Exact probes and target |
| `S-CREDENTIAL-FAIL` | Repeated failed logins to a dummy lab service; no real credentials | Attempt IDs and outcomes |
| `S-DOS-BOUNDED` | Rate-capped SYN/HTTP burst inside the lab | Sent rate/count and interval |
| `S-EXFIL-SYNTHETIC` | Synthetic file/DNS-like transfer to a dummy external sink | Transfer/query IDs; synthetic payload |
| `S-C2-BEACON` | Low-rate periodic requests with seeded jitter to a dummy sink | Beacon schedule |

No arbitrary target, public address, weaponized exploit, `shell=True`, or uncapped generator is permitted.

## Exit gate

- All implementation-blocking P0 questions resolved; SIH provenance may remain pending because it blocks branding/submission claims only.
- ADR-001 through ADR-009 accepted or explicitly replaced.
- Schema, requirements, safety, compute, and source documents agree.
- Reference environment proves Mininet/OVS handshake and project-owned flow/meter/group/mirror/port add/delete/cleanup.
- No code feature phase begins on unresolved contract assumptions.
