# P1 Replay Final Audit

**Evidence ID:** `EV-P1-E2E`  
**Verification ID:** `VER-P1-E2E-02`  
**Run ID:** `P1-REPLAY-20260727T151500Z`  
**State:** `PASSED`

## Commands

```text
make p1-test
.venv/bin/python tools/replay_golden.py --run-id P1-REPLAY-20260727T151500Z
```

## Results

- 49 tests passed, including explicit T-AUD-001 insertion and deletion
  divergence cases in addition to edit, reorder, truncation, invalid
  signature, unanchored-tail, and partial-write coverage.
- The immutable ignored runtime bundle has 11 hashed files; its manifest SHA-256
  is `18290f90e1fe187a168be2f0662432408d6e34c70d1840b47c6e0df00f3da65e`.
- The golden PCAP SHA-256 is
  `625c6af5ff4632cb862214c419b43417fa28c2353decd18d7a28563ad8a49c9b`.
- It emitted five records at each replay stage, 30 valid audit events, and a
  valid Ed25519 checkpoint. A modified disposable audit copy failed at
  sequence 1; the authoritative audit was not mutated.

## Boundary

This is a CI-safe replay result with `NullEnforcer`. The receiver is a local
test receiver, not a separate deployed host, and this evidence makes no live
OVS, trained-model, or public-submission claim.
