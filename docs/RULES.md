# BlockFire Strict Rules

## R-01 — Truth before presentation

Every metric, architecture statement, completion claim, and demo statement must be traceable to evidence. Planned targets must be labeled `target`; measured results must include data version, code revision, command, environment, and timestamp.

## R-02 — Research claims

- “Known-attack classification” is allowed only for classes present during training.
- “Unseen-family detection” is allowed only for a family excluded from every training and calibration input.
- “Zero-day detection” is prohibited unless the team defines and passes an accepted open-set protocol and clearly states its limitations.
- Accuracy alone is insufficient; report per-class precision, recall, F1, false-positive rate, calibration, and support.
- Test data may be evaluated repeatedly but must never drive model, threshold, reward, or feature selection.

## R-03 — Data integrity

- Every dataset must have a source URL, license/terms, checksum, retrieval date, schema, row/flow counts, and permitted use.
- Dataset adapters must document semantic mappings; matching column names are not proof of matching meaning.
- External datasets remain separate benchmarks until a mapping verification gate passes.
- Captures/scenarios are assigned wholly to one of train, calibration, validation, or test.
- Derived artifacts carry source capture IDs and transformation versions.

## R-04 — Schema discipline

- Raw flow records, persistent feature records, model vectors, verdicts, policy contexts, decisions, enforcement results, and audit records are different schemas.
- Schemas are versioned and hashable.
- No untyped dictionaries cross module boundaries.
- Frozen schemas change only through an ADR and migration plan.

## R-05 — Safety and isolation

- Attack tools run only in an isolated Mininet VM or explicitly approved cyber range.
- The lab must not bridge attack namespaces to production, campus, home, or public networks.
- Scenario control defaults disabled.
- The management channel is explicitly allowlisted before live enforcement.
- BlockFire may remove only rules carrying its own cookie/tag.
- A kill switch and cleanup verification are required before attack or enforcement demos.

## R-06 — Decision separation

The detector reports threat evidence. The Zero Trust context engine reports subject/device/context evidence. Asset criticality reports potential impact. The policy engine decides. The enforcer applies. Do not collapse these stages into one opaque score without preserving the components.

## R-07 — Policy learning

- A deterministic policy is the first executable baseline.
- Any learned policy must be compared with tuned deterministic, always-allow, always-block, random, and cost-sensitive supervised/contextual baselines as applicable.
- PPO is admitted only if actions affect future environment state beyond bookkeeping counters.
- Failure to beat a baseline is a result, not permission to tune on test data.

## R-08 — Enforcement correctness

- The inline enforcement point is the OVS core/zone boundary, not an arbitrary destination host.
- `ALLOW`, `BLOCK`, `RATE_LIMIT`, and `QUARANTINE` each require defined placement, precedence, TTL, idempotency, rollback, and verification.
- Latency is measured from decision-ready window emission to verified rule application. Time-to-first-decision is reported separately.

## R-09 — Audit language

A local hash chain is “tamper-evident relative to a trusted checkpoint,” not immutable or tamper-proof. Claims about deletion, truncation, or rewrite resistance require a separately host-retained signed checkpoint. Independent-party control may be claimed only when a genuinely separate party operates the anchor.

## R-10 — API security

Control, enforcement, and tamper-demo operations require authentication and explicit demo mode. Services bind to loopback by default. The tamper demo works only on a disposable copy and cannot mutate authoritative evidence.

## R-11 — Completion

Code presence is not completion. Every work item follows `DEFINITION_OF_DONE.md`; every phase follows its exit gate.

## R-12 — Scope control

Staff count and calendar duration may change. Scope is controlled by dependency and evidence gates, not by fixed person-week assumptions. Optional innovations cannot block the core vertical slice.

## R-13 — History

Logs and ledgers are append-only. Corrections add a new entry referencing the old entry. Do not rewrite failed experiments or erase blockers.
