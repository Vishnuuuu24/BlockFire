# BlockFire Agent Instructions

This file applies to the entire repository.

## Mission

Build a defensible hackathon prototype of an AI-assisted, Zero-Trust-aware network policy and enforcement system. The product must demonstrate a reproducible path from observed traffic to evidence, decision, enforcement, and audit verification. It is a research prototype, not a production firewall.

## Read order

Before changing the repository, read:

1. `docs/00_README.md`
2. `docs/PROJECT_STATUS.md`
3. `docs/RULES.md`
4. The active phase file under `docs/phases/`
5. Any domain document named by that phase

Do not read the entire `docs/` tree by default. Load only:

- the active phase;
- the domain specifications it directly names;
- ADRs governing contracts you will touch;
- the relevant ledger/log rows.

Historical phases, the original plan, source research, unrelated ADRs, and old logs stay out of working context unless needed for a specific question.

## Non-negotiable rules

- Do not claim a requirement, phase, model, metric, or demo is complete without registered evidence.
- Do not describe held-out attack-family results as proof of real zero-day detection.
- Do not mix dataset rows until feature semantics, label mapping, license, and split provenance are verified.
- Split data by capture/scenario before producing overlapping windows. Never randomly split adjacent windows across train and test.
- Keep detection evidence, access-context risk, asset criticality, and policy decisions separate.
- A high-value asset is not a more trustworthy asset.
- Start with deterministic policy baselines. PPO is allowed only after action-dependent environment transitions are demonstrated.
- Attack generation and live enforcement must run only inside the isolated Mininet lab.
- Control and tamper-demo endpoints require explicit demo mode, authentication, and loopback or lab-only binding.
- Never run destructive firewall cleanup against host-wide rules. BlockFire rules must carry a dedicated cookie/tag and cleanup may target only those rules.
- Preserve every experiment attempt. Append; do not overwrite.
- Do not commit datasets, PCAPs, secrets, model binaries, generated reports, or runtime logs unless a tracked exception says otherwise.
- Do not commit or push unless the user explicitly requests it.

## Change protocol

Every material change must have:

- a requirement or work-item ID;
- tests or a documented reason tests cannot yet run;
- an evidence destination;
- updated status/ledger entries;
- no unresolved contradiction with an accepted ADR.

If a proposed change alters a frozen schema, dataset split, security boundary, enforcement placement, or public claim, stop and record a decision proposal before implementation.

## State language

Use the vocabulary for the record type:

- Work/phase: `NOT STARTED`, `IN PROGRESS`, `BLOCKED`, `IMPLEMENTED, NOT VERIFIED`, `VERIFIED`, `ACCEPTED`
- ADR: `PROPOSED`, `ACCEPTED`, `REJECTED`, `SUPERSEDED`
- Claim: `PROPOSED`, `NOT VERIFIED`, `VERIFIED`, `ACCEPTED`, `REJECTED`
- Blocker: `OPEN`, `MONITORING`, `CLOSED`
- Evidence/test: `NOT STARTED`, `IN PROGRESS`, `PASSED`, `FAILED`, `ACCEPTED`
- Source: `PENDING`, `CORROBORATIVE`, `ANECDOTAL`, `CONFIRMED`
- Verification record: `IN PROGRESS`, `PASSED`, `FAILED`, `ACCEPTED`

Composite states are not allowed. Optionality belongs in a separate priority/scope field.

`IMPLEMENTED, NOT VERIFIED` is not done. A passed test is not an accepted phase or claim; the relevant acceptance owner performs that transition.

## Documentation discipline

- Add a new document only when it has a distinct authority or append-only lifecycle.
- Prefer updating an existing authoritative document over creating a parallel summary.
- Keep `MEMORY.md`, `CLAUDE.md`, status, and phase files concise and link outward.
- Never copy full requirements, architecture, or evidence into agent entrypoint files.
