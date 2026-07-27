# Work Ledger

Append state transitions; do not delete completed, failed, or replaced items.

Only the active phase is expanded here. Future phase bullets are promoted to full ledger contracts when their entry gate approaches.

| Work ID | Requirements/contracts | Owner | Assignee/reviewer | Dependencies/blocker | Exact acceptance | State | Evidence |
|---|---|---|---|---|---|---|---|
| P0-W01 | PRD, B-001 | Governance | — / owner | B-001 non-blocking for internal implementation | Official/current statement recorded or conservative reuse wording explicitly accepted | ACCEPTED | EV-P0-CONTRACT |
| P0-W02 | NFR-009, ADR-001, claims | Product/claims | owner / — | P0-W01 helpful | PRD and permitted/prohibited claims approved | ACCEPTED | EV-P0-CONTRACT |
| P0-W03 | NFR-006, NFR-012, requirements/traceability | Architecture | — / owner | P0-W02 | T-PLAN-001 and T-PLAN-002 pass | ACCEPTED | EV-P0-CONTRACT |
| P0-W04 | FR-005, ADR-002, ADR-003, data/schemas | Data | — / reviewer | P0-W10 and P0-W11 | T-CONTRACT-002 plus field-level semantic review | ACCEPTED | EV-P0-CONTRACT |
| P0-W05 | FR-009, ADR-005 | Policy/security | — / reviewer | P0-W10 and P0-W11 | T-CONTRACT-003 and seeded golden cases specified | ACCEPTED | EV-P0-CONTRACT |
| P0-W06 | NFR-003, NFR-011, ADR-006, ADR-009 | Network/security | — / reviewer | P0-W08 and P0-W09 | Namespace, preflight, cleanup, and API safety contract accepted | ACCEPTED | EV-P0-CONTRACT |
| P0-W07 | FR-014, ADR-007 | Audit/security | — / reviewer | P0-W10 | T-P0-003 passes for JCS/hash/signature/checkpoint/host-receiver profile and fixed vector | ACCEPTED | EV-P0-CONTRACT |
| P0-W08 | NFR-007, compute | Network/compute | — / reviewer | B-002 | T-P0-001 passes and environment manifest is captured | ACCEPTED | EV-P0-ENV |
| P0-W09 | ADR-008 | Network | — / reviewer | P0-W08 and P0-W10 | T-P0-002 passes for the direct-OVS path or records evidence for controller promotion | ACCEPTED | EV-P0-CTRL |
| P0-W10 | Project control | Runtime | — / reviewer | — | Safe local/remote bootstrap, ignore rules, and P0-only verification targets; no overwrite | ACCEPTED | EV-P0-GIT |
| P0-W11 | FR-001, FR-002, topology/scenarios/taxonomy | Product/network/data | — / owner | P0-W01 helpful | T-P0-004 passes for manifest, connectivity matrix, bounded scenario catalogue, and label mapping | ACCEPTED | EV-P0-CONTRACT |

## P1 work items

| Work ID | Requirements/contracts | Owner | Assignee/reviewer | Dependencies/blocker | Exact acceptance | State | Evidence |
|---|---|---|---|---|---|---|---|
| P1-W01 | FR-005, FR-019, NFR-012 | Runtime | — / reviewer | P0 contracts accepted | Typed replay config/artifact paths and schema compatibility are exercised in replay | VERIFIED | EV-P1-E2E |
| P1-W02 | FR-003, FR-004, ADR-002 | Data/runtime | — / reviewer | P1-W01 | T-UNIT-001 flow direction, cadence, expiry, and 30-feature extraction pass | VERIFIED | EV-P1-E2E |
| P1-W03 | FR-004, FR-005, ADR-003 | Data/runtime | — / reviewer | P1-W02 | Golden classic-PCAP bytes and hand-computed feature expectations pass | VERIFIED | EV-P1-E2E |
| P1-W04 | FR-008, FR-009 | Policy/security | — / reviewer | P0-W05 | Deterministic threat/access providers preserve unavailable/freshness/separation states | VERIFIED | EV-P1-E2E |
| P1-W05 | FR-010, ADR-004, ADR-005 | Policy/security | — / reviewer | P1-W04 | Deterministic precedence and `NullEnforcer` requested/not-applied semantics pass | VERIFIED | EV-P1-E2E |
| P1-W06 | FR-014, ADR-007 | Audit/security | — / reviewer | P0-W07 | Canonical chain, checkpoint, signature, mutation, truncation, and receiver-linkage tests pass | VERIFIED | EV-P1-E2E |
| P1-W07 | FR-020, NFR-005, NFR-008 | Runtime | — / reviewer | P1-W02..P1-W06 | Bounded replay queue, correlation propagation, and CI-safe replay exit scenario pass | VERIFIED | EV-P1-E2E |
| P1-W08 | FR-018, NFR-001 | Runtime/governance | — / reviewer | P1-W07 | Immutable run manifest hashes config, environment, input, command, results, and artifacts | VERIFIED | EV-P1-E2E |

## P2 work items

| Work ID | Requirements/contracts | Owner | Assignee/reviewer | Dependencies/blocker | Exact acceptance | State | Evidence |
|---|---|---|---|---|---|---|---|
| P2-W01 | FR-001, FR-022, ADR-006 | Network | — / reviewer | P1 accepted | T-NET-001 minimal topology and matrix pass; scale remains optional | IN PROGRESS | EV-P2-NET |
| P2-W02 | FR-002, NFR-003, NFR-011 | Network/security | — / reviewer | P2-W01 | T-SEC-001 preflight, route isolation, kill switch, and scoped cleanup pass | IN PROGRESS | EV-P2-NET |
| P2-W03 | FR-003, NFR-005, NFR-008 | Runtime/network | — / reviewer | P2-W01 | One mirror, counters/reconciliation, and live/replay equivalence pass | IN PROGRESS | EV-P2-NET |
| P2-W04 | FR-002 | Network | — / reviewer | P2-W02 | Bounded benign scenario and ground truth pass | IN PROGRESS | EV-P2-NET |
| P2-W05 | FR-002 | Network | — / reviewer | P2-W02 | Allowlisted attack emulation, caps, and ground truth pass | IN PROGRESS | EV-P2-NET |
| P2-W06 | FR-012, FR-013, ADR-006, ADR-010 | Network/runtime | — / reviewer | ADR-010 accepted | V2 contract plus OF13 table/cookie/barrier/TTL/rollback path pass | IN PROGRESS | EV-P2-NET |
| P2-W07 | FR-013 | Network | — / reviewer | P2-W06 | T-NET-002 and T-NET-005 ALLOW/BLOCK apply, revoke, and restore pass | IN PROGRESS | EV-P2-NET |
| P2-W08 | FR-013 | Network | — / reviewer | P2-W06 | T-NET-003 measured RATE_LIMIT and restoration pass | IN PROGRESS | EV-P2-NET |
| P2-W09 | FR-021, ADR-006 | Network | — / reviewer | P2-W07, P2-W08 | T-NET-006 isolated quarantine/recovery pass, or explicit deferral | NOT STARTED | EV-P2-NET |
| P2-W10 | NFR-002, NFR-005, NFR-008 | Runtime/network | — / reviewer | P2-W03, P2-W06 | T-PERF-001, T-FAILURE-001, and T-OBS-001 records pass | IN PROGRESS | EV-P2-NET |

## Transition format

Add a dated note below when an item changes:

`2026-07-27T09:21:59+0530 | P0-W02 | IN PROGRESS -> ACCEPTED | owner | ADR-001..009 | Owner accepted the planning baseline; execution evidence remains pending.`

`2026-07-27T11:34:07+0530 | P0-W11 | IN PROGRESS -> IMPLEMENTED, NOT VERIFIED | Codex | T-P0-004 / EV-P0-CONTRACT | Added the contract-only reference topology, identity/asset and service manifest, connectivity matrix, bounded scenario catalogue, taxonomy mapping, and negative fixture; direct stdlib test passed, while owner human review and harness-target evidence remain pending.`

`2026-07-27T11:31:58+0530 | P0-W08 | NOT STARTED -> VERIFIED | BlockFire-Lab | T-P0-001 / EV-P0-ENV | Host-only Ubuntu 24.04.4 VM passed Mininet 2.3.0 / OVS 3.3.4 pingall smoke; control and enforcement remain separate work.`

`2026-07-27T12:00:00+0530 | P0-W10 | NOT STARTED -> IMPLEMENTED, NOT VERIFIED | Runtime | EV-P0-GIT / make docs-check | Existing checkout was inspected without reinitializing or altering planning files; stdlib P0 harness and ignore rules added. Contract/control suites remain separately owned and reviewer confirmation is pending.`

`2026-07-27T11:40:56+0530 | P0-W04 | IN PROGRESS -> IMPLEMENTED, NOT VERIFIED | Data | T-CONTRACT-002 / EV-P0-CONTRACT | Strict Pydantic flow/feature contracts plus valid and invalid golden fixtures pass through make contract-test; field-level semantic review remains pending.`

`2026-07-27T11:40:56+0530 | P0-W07 | IN PROGRESS -> IMPLEMENTED, NOT VERIFIED | Audit/security | T-P0-003 / EV-P0-CONTRACT | Fixed JCS/hash/checkpoint/Ed25519 vector, independent OpenSSL verification, and receiver authorization/rollback/linkage profile pass through make checkpoint-contract-test; host receiver implementation is P1 work.`

`2026-07-27T11:52:00+0530 | P0-W05 | IN PROGRESS -> IMPLEMENTED, NOT VERIFIED | Policy/security | T-CONTRACT-003 / EV-P0-CONTRACT | Strict access-context and asset-context contracts, seeded valid/invalid fixtures, generated schemas, and precedence/freshness/missing-evidence checks pass through make context-contract-test; policy scoring and owner review remain pending.`

`2026-07-27T12:05:00+0530 | P0-W09 | NOT STARTED -> BLOCKED | Network | T-P0-002 / EV-P0-CTRL | Temporary bridge add/delete, meter lifecycle, host-only preflight, and foreign-object survival passed; `ovs-ofctl` lacks a barrier command, so no barrier reply or 100-cycle/TTL closure is claimed.`

`2026-07-27T12:05:00+0530 | P0-W06 | IN PROGRESS -> BLOCKED | Network/security | P0-W09 / EV-P0-CTRL | Enforcement/safety acceptance depends on the unresolved P0-W09 barrier control-path gate.`

`2026-07-27T12:18:00+0530 | P0-W09 | BLOCKED -> VERIFIED | Network | T-P0-002 / EV-P0-CTRL | Raw OpenFlow barrier reply, TTL expiry, 100 acknowledged add/revoke cycles, scoped meter cleanup, foreign-object survival, and teardown passed in BlockFire-Lab.`

`2026-07-27T12:18:00+0530 | P0-W06 | BLOCKED -> VERIFIED | Network/security | ADR-006, ADR-009 / EV-P0-CTRL | Host-only/no-default-route preflight, dedicated namespaces, scoped cleanup, and management-safe temporary bridge verification passed; API safety remains contract-only until P5.`

`2026-07-27T12:20:00+0530 | P0-W03..P0-W11 (except P0-W01) | verified/implemented states -> ACCEPTED | owner-directed completion | EV-P0-CONTRACT, EV-P0-ENV, EV-P0-CTRL, EV-P0-GIT | Owner-directed P0 completion accepted after full contract suite, environment smoke, raw-barrier lifecycle smoke, and reconciliation audit. B-001 remains non-blocking for public claims.`

`2026-07-27T12:39:59+0530 | P1-W01..P1-W08 | NOT STARTED -> VERIFIED | Codex self-review | EV-P1-E2E / VER-P1-E2E-01 | `make p1-test` passed 48 tests and the sealed P1-REPLAY-20260727T070959Z golden replay produced five records per pipeline stage, 30 valid audit events, a valid signed checkpoint, a source-input manifest, and BROKEN_AT_N for a modified disposable copy. Owner phase acceptance remains pending.`

`2026-07-27T15:15:00+0530 | P1-W01..P1-W08 | VERIFIED -> ACCEPTED | owner-directed final audit | EV-P1-E2E / VER-P1-E2E-02 | 49 tests passed; explicit insertion and deletion tamper cases closed the audit-coverage gap. Sealed run P1-REPLAY-20260727T151500Z reproduced five stage records, 30 valid audit events, a valid checkpoint, and a disposable-copy BROKEN_AT_N result.`

`2026-07-27T14:01:29+0530 | P0-W01 | NOT STARTED -> ACCEPTED | prior owner-directed P0 acceptance reconciled | EV-P0-CONTRACT / B-001 | Conservative no-official-SIH-claim wording is accepted; B-001 remains MONITORING for branding/submission only.`

`2026-07-27T14:01:29+0530 | P0-W03, P0-W09, P0-W10 | ACCEPTED -> ACCEPTED | final reproducibility audit | VER-P0-FINAL-01 / EV-P0-CONTRACT / EV-P0-CTRL / EV-P0-GIT | T-PLAN-002 semantic reconciliation, committed bootstrap verification, and a rerun T-P0-002 with exact command/source hashes closed the audit findings.`

`YYYY-MM-DDTHH:MM:SSZ | WORK-ID | old -> new | actor | evidence/blocker | note`
