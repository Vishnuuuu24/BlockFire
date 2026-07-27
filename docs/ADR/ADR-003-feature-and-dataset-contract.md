# ADR-003 — Feature and Dataset Contract

**Status:** ACCEPTED  
**Decision class:** D2
**Sources:** SRC-DATA-001, SRC-DATA-002, SRC-DATA-003, SRC-DATA-004, SRC-DATA-005, SRC-DATA-006, SRC-DATA-007, SRC-DATA-008

## Context

The original plan called the vector 30-dimensional, appended six encodings, and then specified a 30-input autoencoder. CIC-IDS2017, UNSW-NB15, and BlockFire windows use different extractors and flow semantics.

## Decision

- `FlowFeaturesV1` persists 30 numeric features plus typed categorical metadata.
- Model transforms declare their own exact dimensions in a manifest.
- The initial anomaly model uses the 30 scaled numeric features.
- External datasets remain separate benchmarks unless re-extracted with the BlockFire extractor or a semantic mapping gate passes.
- Split assignment is by capture/scenario before overlapping windows.
- Dataset-native and live-window metrics are reported separately.

## Consequences

No silent 30/36 mismatch and no false equivalence across whole-flow and rolling-window datasets.
