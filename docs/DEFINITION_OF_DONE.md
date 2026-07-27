# Definition of Done

## Universal work-item DoD

A work item is done only when:

- Requirement and work-item IDs are identified.
- Dependencies and accepted ADRs are satisfied.
- Implementation follows the frozen contract.
- Positive, negative, boundary, and relevant failure-path tests pass.
- Exact verification commands are documented and rerunnable.
- Security and safety controls are tested where applicable.
- Metrics use the correct sealed data and definitions.
- Evidence bundle records commit/revision, environment, config, inputs, outputs, hashes, and limitations.
- Traceability and evidence registers are updated.
- No critical defect or undeclared degradation remains.
- Another contributor reviews it when available; solo mode records self-review.

Code plus a unit test is not sufficient.

## Schema DoD

- JSON Schema generated.
- Golden valid and invalid fixtures.
- Semantic units/direction/missingness documented.
- Backward/forward compatibility tests.
- Schema hash embedded in dependent artifacts.
- Migration or explicit incompatibility path.

## Data/capture DoD

- Source, terms, checksum, retrieval/generation command, counts, and manifest.
- Label and taxonomy mapping reviewed.
- Split membership assigned before windows.
- Leakage, duplicate, NaN/Inf, unit, and ambiguity checks.
- No prohibited/raw artifact committed.

## Model DoD

- Baselines evaluated first.
- Train/calibration/validation/test groups disjoint.
- Preprocessing fitted only on allowed groups.
- Per-class, calibration, false-alert, latency, and support metrics.
- Failure/subgroup/domain limitations documented.
- Model, transform, threshold, schema, data, code, and environment versions bundled.
- Incompatible load fails safely.

## Policy DoD

- Cost/impact semantics documented.
- Safety overrides tested.
- Tuned deterministic baseline included.
- Learned method matches environment semantics.
- Evaluation uses out-of-fold/upstream-unseen evidence and untouched scenarios.
- Availability loss, security impact, action distribution, churn, and enforcement failure reported.

## Enforcement DoD

- Exact PEP, OpenFlow version, table, priority, match, cookie, and timeout.
- Idempotent apply/revoke.
- Barrier acknowledgement and effective network probe.
- Management/ARP safety tests.
- Foreign rules survive cleanup.
- Kill switch restores baseline.
- Every requested action records applied and verified state separately.

## Audit DoD

- Canonicalization and domain separation specified.
- Concurrent/partial-write behavior tested.
- Edit, insertion, deletion, reorder, tail truncation, invalid signature, and unanchored-tail tests.
- Signed checkpoint stored outside mutable log location.
- Threat-model limitations visible.

## API/control DoD

- Typed OpenAPI contract.
- Loopback default.
- Authentication and authorization for sensitive operations.
- Allowlisted identifiers; no arbitrary shell/path/address input.
- Rate/duration/concurrency limits.
- Negative/fuzz tests.
- Control attempts audited.

## Dashboard DoD

- Uses live API contracts.
- Loading, empty, degraded, error, unanchored, and tampered states.
- Evidence components remain separate.
- Target versus measured labels are unambiguous.
- 1366×768 demo check and no console errors.
- Sensitive operations require confirmation and cannot mutate authoritative evidence.

## Phase DoD

- Every mandatory work item meets its DoD.
- Every mandatory traceability row owned exclusively by the phase is verified.
  A row shared with a later phase may remain globally `IN PROGRESS` only when
  the completed phase's scoped evidence is registered and the remaining
  work/test/evidence IDs are explicit.
- Phase exit scenario passes from documented inputs.
- Evidence bundle is sealed.
- Owner accepts the phase after validator verification.

## Release DoD

- Fresh-environment reproduction.
- Three-pass verification complete.
- Critical/high safety and claim defects closed or release blocked.
- Claims ledger accepted.
- Live and backup demos use the same release artifacts.
- Cleanup and rollback verified.
- Known limitations included in README, dashboard, and presentation.
