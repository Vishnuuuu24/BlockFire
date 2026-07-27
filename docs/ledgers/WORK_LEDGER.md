# Work Ledger

Append state transitions; do not delete completed, failed, or replaced items.

Only the active phase is expanded here. Future phase bullets are promoted to full ledger contracts when their entry gate approaches.

| Work ID | Requirements/contracts | Owner | Assignee/reviewer | Dependencies/blocker | Exact acceptance | State | Evidence |
|---|---|---|---|---|---|---|---|
| P0-W01 | PRD, B-001 | Governance | — / owner | B-001 non-blocking for internal implementation | Official/current statement recorded or conservative reuse wording explicitly accepted | NOT STARTED | EV-P0-CONTRACT |
| P0-W02 | NFR-009, ADR-001, claims | Product/claims | owner / — | P0-W01 helpful | PRD and permitted/prohibited claims approved | ACCEPTED | EV-P0-CONTRACT |
| P0-W03 | NFR-006, NFR-012, requirements/traceability | Architecture | — / owner | P0-W02 | T-PLAN-001 and T-PLAN-002 pass | IN PROGRESS | EV-P0-CONTRACT |
| P0-W04 | FR-005, ADR-002, ADR-003, data/schemas | Data | — / reviewer | P0-W10 and P0-W11 | T-CONTRACT-002 plus field-level semantic review | IN PROGRESS | EV-P0-CONTRACT |
| P0-W05 | FR-009, ADR-005 | Policy/security | — / reviewer | P0-W10 and P0-W11 | T-CONTRACT-003 and seeded golden cases specified | IN PROGRESS | EV-P0-CONTRACT |
| P0-W06 | NFR-003, NFR-011, ADR-006, ADR-009 | Network/security | — / reviewer | P0-W08 and P0-W09 | Namespace, preflight, cleanup, and API safety contract accepted | IN PROGRESS | EV-P0-CONTRACT |
| P0-W07 | FR-014, ADR-007 | Audit/security | — / reviewer | P0-W10 | T-P0-003 passes for JCS/hash/signature/checkpoint/host-receiver profile and fixed vector | IN PROGRESS | EV-P0-CONTRACT |
| P0-W08 | NFR-007, compute | Network/compute | — / reviewer | B-002 | T-P0-001 passes and environment manifest is captured | NOT STARTED | EV-P0-ENV |
| P0-W09 | ADR-008 | Network | — / reviewer | P0-W08 and P0-W10 | T-P0-002 passes for the direct-OVS path or records evidence for controller promotion | NOT STARTED | EV-P0-CTRL |
| P0-W10 | Project control | Runtime | — / reviewer | — | Safe local/remote bootstrap, ignore rules, and P0-only verification targets; no overwrite | NOT STARTED | EV-P0-GIT |
| P0-W11 | FR-001, FR-002, topology/scenarios/taxonomy | Product/network/data | — / owner | P0-W01 helpful | T-P0-004 passes for manifest, connectivity matrix, bounded scenario catalogue, and label mapping | IN PROGRESS | EV-P0-CONTRACT |

## Transition format

Add a dated note below when an item changes:

`2026-07-27T09:21:59+0530 | P0-W02 | IN PROGRESS -> ACCEPTED | owner | ADR-001..009 | Owner accepted the planning baseline; execution evidence remains pending.`

`YYYY-MM-DDTHH:MM:SSZ | WORK-ID | old -> new | actor | evidence/blocker | note`
