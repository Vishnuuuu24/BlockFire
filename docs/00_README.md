# BlockFire Documentation Map

## Purpose

This directory is the control plane for the BlockFire hackathon project. It separates product intent, architecture, requirements, execution, evidence, and historical logs so that plans do not silently become claims.

The original `history/BlockFire_50pct_Implementation_Plan.md` is preserved as a legacy input proposal. Its author intentionally produced a plan covering roughly the first half of the implementation vision; subsequent team discussion correctly identified that it did not yet close execution, validation, safety, and evidence details. Its internal ADR labels are legacy labels. It is not an implementation-status record and is not authoritative where it conflicts with the documents below.

## Current truth

- P0 is accepted and P1 has verified replay-only implementation evidence; P1 owner acceptance remains pending.
- The repository contains a CI-safe runtime for golden-PCAP replay, deterministic stubs, `NullEnforcer`, and audit/checkpoint verification.
- No trained model, live API/dashboard, or live OVS enforcement implementation exists yet.
- Official SIH 2026 provenance remains unverified, but this does not block internal implementation; it blocks only public branding and final-submission claims.

## Authority order

When documents conflict, use this order:

1. `RULES.md`
2. Accepted ADRs under `ADR/`
3. `PRD.md` and `REQUIREMENTS.md`
4. `ARCHITECTURE.md`, `SCHEMA_CONTRACTS.md`, `DATA_SPEC.md`, and `SECURITY_THREAT_MODEL.md`
5. Active phase work item
6. `VALIDATION_PLAN.md` and `DEFINITION_OF_DONE.md`
7. Claims, evidence, work, and blocker ledgers
8. `PROJECT_CONTROL.md`
9. Historical plans and logs

No document may override an explicit user instruction.

## Document map

| Document | Purpose |
|---|---|
| `PRD.md` | Product problem, users, value, scope, and demo narrative |
| `REQUIREMENTS.md` | Identified functional and non-functional requirements |
| `ARCHITECTURE.md` | Corrected system boundaries and runtime design |
| `SCHEMA_CONTRACTS.md` | Versioned inter-module record contracts |
| `DATA_SPEC.md` | Flow identity, windows, features, labels, datasets, and split rules |
| `SECURITY_THREAT_MODEL.md` | Assets, attackers, safety boundaries, threats, and mitigations |
| `TECH_STACK.md` | Selected technologies and deferred alternatives |
| `COMPUTE_POLICY.md` | macOS, Linux VM, CI, privilege, storage, and training boundaries |
| `DECISIONS.md` | Decision index and open decision queue |
| `ADR/` | One record per material architectural decision |
| `PHASE_PLAN.md` | Gate-driven delivery order |
| `phases/` | Acceptance contract for each phase |
| `WORKSTREAMS.md` | Dynamic one-, two-, and multi-contributor allocation |
| `TWO_PERSON_ROADMAP.md` | Current parallel development map without time assumptions |
| `VALIDATION_PLAN.md` | Test strategy, metrics, datasets, and release evidence |
| `DEFINITION_OF_DONE.md` | Universal and artifact-specific completion rules |
| `TRACEABILITY.md` | Requirement-to-phase-to-test-to-evidence map |
| `EVIDENCE_REGISTER.md` | Evidence inventory and verification state |
| `SOURCE_REGISTER.md` | Internet and practitioner sources used to validate the plan |
| `RULES.md` | Strict engineering, research, safety, and claim rules |
| `PROJECT_CONTROL.md` | Governance, change control, gates, and reviews |
| `PROJECT_STATUS.md` | Current state, next gate, blockers, and verified facts |
| `RISKS.md` | Live risk register |
| `MEMORY.md` | Compact continuity summary; never the sole source of truth |
| `ledgers/WORK_LEDGER.md` | Append-only work-item state |
| `ledgers/BLOCKER_LEDGER.md` | Blocking conditions, owners, and exit evidence |
| `ledgers/CLAIMS_LEDGER.md` | Public/demo claims and evidence thresholds |
| `logs/` | Append-only experiment, training, integration, and audit logs |

## Operating loop

1. Read current status and active phase.
2. Select a ready work item.
3. Confirm requirements, ADRs, safety constraints, and evidence target.
4. Implement the smallest coherent change.
5. Run the required validation.
6. Register evidence and update ledgers.
7. Update project status only after the evidence state changes.

## Context-budget policy

The repository is modular so that a contributor does not load all documents:

- **Always:** agent entrypoint, this map, current status, active phase.
- **As needed:** one or two domain authorities and the ADRs being changed.
- **At verification gates:** traceability, evidence, claims, risks, and relevant logs.
- **Research/audit only:** source register and original plan.
- **Never by default:** completed phase files and unrelated historical logs.

New document categories require a distinct authority or append-only lifecycle. Otherwise update the existing source of truth.
