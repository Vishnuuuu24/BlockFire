# P5 — API, Dashboard, and Integrated Demonstration

**Entry for implementation:** P1 contracts accepted; P2/P3 integrations may arrive in parallel  
**Entry for phase acceptance:** P2 and P3 accepted; deterministic policy is sufficient, while final release still requires P4 policy selection

## Objective

Make the evidence chain understandable and operable in a safe hackathon demonstration.

## Work

- P5-W01 Implement query persistence and migrations.
- P5-W02 Implement read API, pagination, health, model/policy metadata, and WebSocket.
- P5-W03 Implement allowlisted authenticated scenario-control jobs.
- P5-W04 Implement safe sandbox-copy tamper job.
- P5-W05 Build Live Operations view.
- P5-W06 Build Decision Explanation view with separated evidence.
- P5-W07 Build Model/Policy Evidence view with limitations.
- P5-W08 Build Audit Integrity view with local and external-anchor states.
- P5-W09 Expose requirement, test, evidence, and claim IDs in the decision/evidence details without cluttering the main live view.
- P5-W10 Integrate graceful shutdown, degraded state, cleanup, and recovery.
- P5-W11 Rehearse the five-minute narrative against actual measured artifacts.

## Exit scenario

A bounded scenario appears live, an explainable decision is enforced and verified, the authoritative chain verifies, a disposable copy fails at the exact edit, and every displayed metric links to registered evidence.
