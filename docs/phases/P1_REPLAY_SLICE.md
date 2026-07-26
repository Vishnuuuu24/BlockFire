# P1 — Deterministic Replay Vertical Slice

**Entry:** P0 accepted

## Objective

Prove the entire logical pipeline without privileged networking or trained models.

## Work

- P1-W01 Scaffold the runtime package, typed configuration, and artifact paths from the accepted P0 schemas/fixtures.
- P1-W02 Build bidirectional flow assembler and 30-feature extractor.
- P1-W03 Create golden PCAP/packet fixtures and hand-computed feature expectations.
- P1-W04 Implement deterministic stub threat/access evidence providers.
- P1-W05 Implement deterministic safety policy and `NullEnforcer`.
- P1-W06 Implement canonical audit writer, verifier, host-side Ed25519 checkpoint receiver, and tamper/truncation cases.
- P1-W07 Implement replay orchestrator with bounded queues and correlation IDs.
- P1-W08 Produce machine-readable run manifest and evidence bundle.

## Exit scenario

One command processes a golden PCAP and produces schema-valid flows, explainable decisions, null enforcement results, an intact audit result, and exact failure on modified evidence. CI runs it without Mininet or external datasets.
