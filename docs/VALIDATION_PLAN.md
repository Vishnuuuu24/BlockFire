# Validation Plan

## Validation layers

| Layer | Purpose | Example IDs |
|---|---|---|
| Unit | Feature math, scoring rules, hash functions, config | T-UNIT-* |
| Schema/contract | Producer-consumer and artifact compatibility | T-CONTRACT-* |
| Replay integration | End-to-end without privileges | T-REPLAY-* |
| Live network | Topology, capture, OVS effects, rollback | T-NET-* |
| Data | Provenance, labels, splits, leakage, quality | T-DATA-* |
| Model | Known, calibration, anomaly/OOD proxy, domain shift | T-ML-* |
| Policy | Baselines, cost trade-off, transition validity | T-POL-* |
| Security | Isolation, auth, injection, secrets, cleanup | T-SEC-* |
| Audit | Integrity, truncation, signature, recovery | T-AUD-* |
| API/UI | Endpoints, WebSocket, states, demo controls | T-E2E-* |
| Performance | Stage-specific latency, throughput, load/degraded state | T-PERF-* |
| Release | Fresh setup, demo, evidence, claim reconciliation | T-REL-* |

## Mandatory named tests

| ID | Test |
|---|---|
| T-PLAN-001 | Every requirement maps to exact work, test, and evidence IDs |
| T-PLAN-002 | Cross-document architecture, claim, phase, and state audit over current authorities, explicitly excluding `docs/history/**` |
| T-P0-001 | Reference Linux/Mininet/OVS environment smoke |
| T-P0-002 | Direct-OVS connectivity, cookie add/delete, barrier, meter, TTL/rollback, and 100-cycle owned-object cleanup |
| T-P0-003 | Independent fixed JCS/event/checkpoint/Ed25519 vector plus receiver auth/rollback contract |
| T-P0-004 | Minimal/scale topology, service matrix, scenario caps, ground truth, and kill-switch contract |
| T-UNIT-001 | Golden bidirectional flow/window/feature math |
| T-CONTRACT-001 | Model artifact refuses mismatched schema/transform |
| T-CONTRACT-002 | Flow and feature schemas accept golden valid fixtures and reject invalid fixtures |
| T-CONTRACT-003 | Access context and asset criticality remain separate contracts |
| T-DATA-001 | No capture/scenario group crosses partitions |
| T-DATA-002 | Adjacent/overlapping windows remain in one partition |
| T-DATA-003 | Provenance, terms, checksum, unit, label, duplicate, NaN/Inf, and ambiguity audit |
| T-CONTEXT-001 | Seeded context freshness, missing-signal, reason-code, and resource-risk scenarios |
| T-ML-001 | Known-attack grouped sealed-scenario evaluation |
| T-ML-002 | Calibration reliability, Brier/log loss, and threshold evidence |
| T-ML-003 | Leave-one-family-out proxy with family excluded from all fitting |
| T-ML-004 | Cross-domain Mininet evaluation reported separately |
| T-POL-001 | Tuned deterministic baseline comparison |
| T-POL-002 | Learned-policy transition-validity gate |
| T-NET-001 | Minimal role-complete topology and expected connectivity matrix |
| T-NET-002 | BLOCK barrier and connectivity effect, then revoke/expire |
| T-NET-003 | RATE_LIMIT measured effect and revoke/expire |
| T-NET-004 | Management, ARP, and foreign-rule survival |
| T-NET-005 | ALLOW removes only the exact owned mitigation and restores expected connectivity |
| T-NET-006 | Optional QUARANTINE isolation, remediation/management survival, and recovery |
| T-NET-007 | Optional 12-protected-plus-3-external scale profile and connectivity matrix |
| T-SEC-001 | Attacker namespaces cannot reach prohibited real networks |
| T-SEC-002 | Unauthorized control requests rejected |
| T-SEC-003 | Scenario inputs cannot inject commands/paths/addresses |
| T-AUD-001 | Edit/delete/insert/reorder exact divergence |
| T-AUD-002 | Tail truncation detected against signed external head |
| T-AUD-003 | Partial-write recovery and unanchored-tail state |
| T-E2E-001 | Golden replay vertical slice |
| T-REPLAY-001 | Replay equivalence on declared fields/timestamp tolerances outside Linux |
| T-E2E-003 | Read API contract, pagination, and evidence lookup |
| T-E2E-004 | WebSocket ordering, reconnect, and degraded-state behavior |
| T-E2E-005 | Dashboard loading/empty/error/degraded/evidence-label states at demo resolution |
| T-E2E-006 | Full safe closed-loop live demonstration |
| T-FAILURE-001 | Queue saturation, OpenFlow control-path loss, process crash, disk-full/quota, and shutdown recovery |
| T-OBS-001 | Correlation IDs, queue depth/drop, active objects, latency stages, and verifier state |
| T-PERF-001 | Monotonic-clock p50/p95/p99 stage measurements under declared load |
| T-REL-001 | Fresh-environment reproduction |
| T-REL-002 | Claims ledger matches dashboard, report, slides, and demo |

## Detection metrics

- per-class precision, recall, F1, and support;
- macro-F1 and balanced accuracy;
- attack-vs-benign PR-AUC and ROC-AUC;
- benign false-positive rate and false alerts per unit time;
- event-level scenario detection and time-to-detect;
- Brier score, log loss, reliability diagram, and stated ECE bins;
- inference latency and throughput.

No numeric threshold is frozen before a leakage-safe pilot. After the pilot, targets are proposed through change control and evaluated on sealed test scenarios.

## Unseen-family/OOD proxy

- Family is absent from model, preprocessing, calibration, threshold, and policy fitting.
- Report AUROC/AUPR and recall at a validation-selected benign-FPR budget.
- Report each family and cross-domain result separately.
- Use grouped bootstrap confidence intervals where sample structure permits.
- State that the protocol is an unseen-family/OOD proxy, not proof of a real zero-day exploit.

## Policy metrics

- attack impact prevented;
- attack events handled;
- legitimate throughput/availability lost;
- benign BLOCK/QUARANTINE rates;
- enforcement success/failure;
- action distribution and rule churn;
- time-to-effective-enforcement;
- simulator-specific cumulative reward as secondary only.

## Performance timestamps

Record:

1. attack/first packet observed;
2. flow snapshot emitted;
3. decision completed;
4. FlowMod sent;
5. barrier reply received;
6. network probe confirms effect.

Latency intervals use a monotonic clock; UTC wall time is retained only for cross-record correlation. Report p50/p95/p99 with run count, environment, load, and degraded-state counters.

RATE_LIMIT acceptance freezes protocol, target rate, burst, warm-up, measurement duration, and tolerance in the scenario manifest. Replay/live equivalence compares schema, direction, counters, flags, and features within declared floating/timestamp tolerances rather than raw record bytes.

Reliability testing includes bounded queue saturation, OpenFlow control-path loss, core-process termination, disk-full/storage-quota behavior, PCAP rotation, graceful shutdown, and restart reconciliation.

## Audit validation

Verifier distinguishes:

- valid through signed head;
- valid with unanchored tail;
- exact broken sequence;
- stale checkpoint;
- invalid signature;
- partial final record.

## Evidence bundle

Each run directory contains:

```text
manifest.json
command.txt
environment.json
config/
results.json
stdout.log
stderr.log
artifacts/
```

Files are hashed; retries receive new run IDs.
