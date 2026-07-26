# P3 — Threat and Access-Context Intelligence

**Entry:** P1 accepted; P2 capture manifests available for final domain evaluation

## Objective

Replace stub evidence with leakage-safe, versioned, explainable models and context rules.

## Work

- P3-W01 Create dataset provenance manifests and license records.
- P3-W02 Assign capture/scenario groups to splits before window generation.
- P3-W03 Run data-quality, duplicate, NaN/Inf, unit, label, and leakage audits.
- P3-W04 Train simple supervised baselines and calibrate attack-vs-benign probability on disjoint groups.
- P3-W05 Compare anomaly baselines: PCA reconstruction, Isolation Forest, then autoencoder only if valuable.
- P3-W06 Implement known/unknown abstention contract.
- P3-W07 Implement identity/device/behavior/network context providers with freshness and reason codes.
- P3-W08 Evaluate known scenarios, held-out-family proxy, and cross-domain Mininet scenarios separately.
- P3-W09 Register model, transform, threshold, schema, and data-manifest artifacts.

## Exit gate

Every headline metric comes from sealed grouped scenarios; component scores retain their meaning; external-dataset and live-domain results are separate; no zero-day claim appears.

