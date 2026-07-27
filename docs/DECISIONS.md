# Decision Register

## Accepted planning baseline

The owner accepted this planning baseline on 2026-07-27. Implementation must not silently alter an accepted decision.

| ADR | Decision | Status |
|---|---|---|
| ADR-001 | Product and claim boundary | ACCEPTED |
| ADR-002 | Flow direction, windows, and latency | ACCEPTED |
| ADR-003 | Feature and dataset contract | ACCEPTED |
| ADR-004 | Policy-learning method gate | ACCEPTED |
| ADR-005 | Zero Trust evidence and asset-risk separation | ACCEPTED |
| ADR-006 | OVS/OpenFlow enforcement point | ACCEPTED |
| ADR-007 | Tamper-evident audit and external checkpoints | ACCEPTED |
| ADR-008 | Runtime and stack freeze process | ACCEPTED |
| ADR-009 | Safe control API and demo mutation | ACCEPTED |
| ADR-010 | Live enforcement result contract | ACCEPTED |

## Open decisions

| ID | Decision needed | Blocking |
|---|---|---|
| OD-001 | Official event/year/problem-statement provenance | Public branding and submission claims; blocked by B-001 |
| OD-002 | Linux reference runtime and hypervisor | P0 environment gate; blocked by B-002 |
| OD-005 | Whether PPO is required by the actual problem statement or remains an optional innovation | Learned-policy phase |

## Resolved planning decisions

| ID | Resolution | Authority |
|---|---|---|
| OD-003 | Direct `ovs-ofctl` is the core default; promote an OS-Ken library controller only for a demonstrated reactive requirement | ADR-008 |
| OD-006 | Proposed host-side Ed25519 checkpoint receiver on the host-only network; private key remains outside the Mininet VM; acceptance awaits T-P0-003 and owner review | ADR-007; B-005 monitoring |
| OD-004 | Six bounded reference scenario contracts proposed in P0; exact rate/port manifests freeze with implementation fixtures | P0-W11 |

## Decision rule

Choose the simplest option that meets requirements and preserves the later extension path. Novelty alone is not a reason to add a dependency to the critical path.

## Legacy-plan correction crosswalk

| Legacy issue | Corrected resolution | Authority |
|---|---|---|
| “50%” mixed plan and completion status | Gate/evidence states; core vertical slice after P5 | Phase Plan, Project Status |
| Six fixed roles and person-week assumptions | Dynamic capability lanes; current two-person view only | Workstreams, Two-Person Roadmap |
| 12 versus 15 host wording | Minimal role-complete Must topology plus optional 12-protected + 3-external scale profile | P0-W11, FR-001, FR-022 |
| Five-second window versus sub-second/250-ms claim | One-second emissions, five-second horizon, stage-specific timing | ADR-002 |
| Directional five-tuple called bidirectional | Originator/responder flow key plus snapshot ID | Architecture, Data Spec |
| 30 features plus six encodings versus 30-input model | 30 persistent numeric fields; each transform declares exact dimension | ADR-003 |
| Weak src/dst/time label join | Scenario/event/capture/full-key ground truth; ambiguous state | Data Spec |
| Random row stratification with overlapping windows | Capture/scenario split before window generation | Rules, Data Spec |
| CICIDS and UNSW treated as directly mergeable | Separate benchmarks unless same-extractor/semantic gate passes | ADR-003 |
| Held-out family called zero-day | Unseen-family/OOD proxy with explicit limitation | ADR-001, Claims Ledger |
| Closed-set classifier says unknown | Orchestrator abstention/OOD contract | Schema Contracts |
| Arbitrary 0.6/0.4 fusion | Preserve components; validation-selected decision thresholds | Schema Contracts, Validation |
| Asset criticality increased trust | Resource impact separated from access-context risk | ADR-005 |
| Action-independent replay called PPO environment | Contextual policy by default; PPO transition gate | ADR-004 |
| Reward made BLOCK/ALLOW dominate | Outcome loss: prevented harm minus service/action/churn costs | ADR-004 |
| Single sine time feature | Named sine and cosine fields | Schema Contracts |
| Host iptables `FORWARD` as PEP | OVS/OpenFlow zone-boundary PEP | ADR-006 |
| Quarantine described as iptables VLAN movement | Optional OVS isolation/redirect with recovery test | FR-021, ADR-006 |
| API auth/RBAC deferred while controls launch attacks | Loopback, demo mode, authorization, allowlisted scenarios | ADR-009 |
| Local chain/database anchor called sufficient | JCS hash chain plus host-side signed checkpoints | ADR-007 |
| Merkle/Fabric/IPFS on core path | Simple signed checkpoint core; distributed/content-addressed work optional | P7 |
| Absolute fixed-seed identity | Pinned manifests plus declared numerical/statistical tolerances | Validation Plan |
| Arbitrary metric thresholds frozen before pilots | Targets proposed only after leakage-safe baseline | Requirements, Validation |
| Stack versions frozen before compatibility | Linux/direct-OVS smoke before exact lock | ADR-008 |
| Attack tools lacked complete range safety | Bounded allowlisted scenarios, ROE, egress preflight, kill switch | Threat Model, P0-W11 |
| PostgreSQL required for a single-node demo | SQLite core behind repository interface; PostgreSQL optional | Tech Stack |
