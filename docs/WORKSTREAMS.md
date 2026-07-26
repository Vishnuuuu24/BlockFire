# Dynamic Contributor Workstreams

## Principle

Contributor count is a runtime variable. Work is assigned through capability lanes and dependency-ready items.

## Capability lanes

| Lane | Scope | Primary interfaces |
|---|---|---|
| Contracts and governance | Requirements, ADRs, claims, status, evidence | All schemas and gates |
| Data and detection | Capture manifests, features, datasets, models, evaluation | `FlowFeatures`, `ThreatVerdict` |
| Policy and Zero Trust | Context sources, resource risk, deterministic/learned policy | `PolicyContext`, `PolicyDecision` |
| Network and enforcement | Mininet, OVS mirror, scenarios, enforcer, safety | `FlowRecord`, `EnforcementResult` |
| Audit and distributed evidence | Canonical log, signed checkpoints, optional Merkle/Fabric adapter | `AuditEvent`, `SignedCheckpoint` |
| API, dashboard, and demo | Persistence, jobs, WebSocket, UI, narrative | Read models and control commands |
| Validation and evidence | Test harnesses, manifests, traceability, release | All acceptance outputs |

## Assignment fields

Every work item records:

- owner capability;
- current assignee, optional;
- reviewer, optional;
- dependencies;
- contracts touched;
- acceptance and evidence;
- blocked-by state.

## One active contributor

Follow the phase critical path. Within a phase, finish contract-first work, then implementation, then evidence. Do not hold several half-integrated branches.

## Two active contributors

Use `TWO_PERSON_ROADMAP.md`. Neither contributor owns a permanent technology silo; ownership may change at phase boundaries.

## More contributors

Claim ready items from additional lanes. Preserve one contract owner per interface and one integrator for each phase. More people do not waive reviews or permit incompatible parallel schemas.

## Review rule

When another contributor is available, D1/D2 and safety-sensitive changes require a second-person review. In solo mode, record the self-review checklist and seek independent review before a public live demonstration where practical.
