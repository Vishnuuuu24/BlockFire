# Project Control

## Governance model

BlockFire uses gate-driven delivery. Phases may overlap only where their contracts are frozen and their dependencies are satisfied. Contributor count is dynamic.

## Roles

Roles are capabilities, not permanent people:

- Product/claim owner
- Architecture owner
- Data/model owner
- Network/enforcement owner
- Runtime/API/UI owner
- Validation/evidence owner

One person may hold several roles. A role change updates `WORKSTREAMS.md`; it does not rewrite the plan.

## Decision classes

| Class | Examples | Required control |
|---|---|---|
| D0 local/reversible | Refactor, naming, internal test helper | Work-item note |
| D1 contract-affecting | Schema field, API shape, metric definition | Decision log and reviewer |
| D2 architecture/security/claim | Enforcement placement, dataset split, public claim | ADR, evidence, owner approval |

## Phase gate protocol

1. Phase owner presents every acceptance item.
2. Validator checks commands and evidence, not descriptions.
3. Failed items remain open with explicit blocker entries.
4. Phase becomes `VERIFIED` only when all mandatory checks pass.
5. Owner moves it to `ACCEPTED`; optional items do not block unless promoted.

## Change control

A change request records:

- change ID and date;
- affected requirements/ADRs/schemas;
- reason and alternatives;
- migration or rollback;
- validation impact;
- approval state.

Emergency safety fixes may land first but must be documented before further feature work.

## Review cadence

Reviews are event-driven rather than calendar-dependent:

- contract review when a D1/D2 decision changes;
- integration review when two modules first connect;
- evidence review before any metric or public claim;
- release review before a demo package is marked accepted.

## Verification ladder

Every planning baseline and release candidate receives three Codex-led passes:

1. **Consistency pass:** IDs, contracts, dimensions, dependencies, claims, tests, and evidence links agree internally.
2. **External-evidence pass:** material decisions are checked against current primary/official sources; research papers are used where official documentation cannot answer the question; Reddit and practitioner discussion are treated only as anecdotal stress tests.
3. **Execution-readiness pass:** an adversarial review asks whether a new contributor can run the step, observe failure, recover safely, produce evidence, and avoid making a stronger claim than the evidence supports.

An independent teammate review is encouraged after these passes and is recorded as a separate human verification, not merged into the Codex-led passes.

## Branch and merge policy

When Git is initialized:

- protected primary branch;
- short-lived `feat/`, `fix/`, `docs/`, and `experiment/` branches;
- pull request with requirement/work-item IDs;
- green required checks;
- at least one reviewer when more than one contributor is active;
- squash merge unless preserving experiment history requires otherwise.

## Status vocabulary

Only the typed states defined in `AGENTS.md` may be used for each record class. Percent-complete figures are prohibited unless derived mechanically from accepted gates and shown with the formula.
