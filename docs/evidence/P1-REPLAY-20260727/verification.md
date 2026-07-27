# P1 Replay Verification Evidence

**Evidence ID:** `EV-P1-E2E`
**Verification ID:** `VER-P1-E2E-01`
**Run ID:** `P1-REPLAY-20260727T070959Z`
**State:** `PASSED`

## Commands

```text
make p1-test
.venv/bin/python tools/replay_golden.py --run-id P1-REPLAY-20260727T070959Z
```

The suite passed 48 tests. The sealed local bundle is intentionally ignored runtime evidence at `runs/P1-REPLAY-20260727T070959Z/`; it is not a Git-tracked PCAP, key, or runtime log. Its environment record includes SHA-256 entries for replay-relevant local source/test/contract inputs, so the uncommitted source state is auditable.

## Recorded outcome

- Five packet-derived `FlowRecordV1`/`FlowFeaturesV1` records and five deterministic evidence, decision, and `NullEnforcer` records were emitted.
- The bounded queue reached depth 2 of 32 with zero drops and no degraded state.
- The canonical audit chain contains 30 events and verifies `VALID` against a signed Ed25519 checkpoint.
- A copied audit log was modified only in the disposable tamper-demo path; verification returned `BROKEN_AT_N` at sequence 1. The authoritative audit log was not modified.
- The replay input decodes to five packets with SHA-256 `625c6af5ff4632cb862214c419b43417fa28c2353decd18d7a28563ad8a49c9b`.

## Integrity references

| Artifact | SHA-256 |
|---|---|
| Bundle manifest | `c4213d197e144beaed8a7cf10517785a55bb1c9da7534b6adcde35b755e2986b` |
| Results | `c2c9360e0508f54c7fe52938c28ac8cff49e7f4d6aeb12004443ba3db2b35689` |
| Authoritative audit log | `00591bda39fabe3a914a67fee47fa29178c4960b5651d48e9b4601937ace2caf` |
| Signed checkpoint | `8a41600c7e1f63038748a8d2fa0b06918ad0f1c9addbb724931cb00a1ce0af0c` |
| Tamper verification result | `d653ccd2cee8de661510b53f8933f7c69731fc72487b9a159f26074fd0306b6c` |

## Boundary

The checkpoint receiver used here is a local CI test receiver. This evidence proves the P1 replay contract and tamper-detection behavior; it does not prove a separately deployed host receiver, live OVS enforcement, real attack detection, model quality, or a production firewall. P1 remains `VERIFIED` pending owner acceptance.
