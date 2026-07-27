# Evidence Register

P1 replay-runtime evidence is registered below. This register must never list planned files as verified, and P1 replay evidence must not be presented as live enforcement, trained-model, or deployed-host evidence.

| Evidence ID | Work/test | Artifact | State | Verified revision | Notes |
|---|---|---|---|---|---|
| EV-0001 | Planning audit | Legacy plan findings plus `evidence/PLAN-AUDIT-20260726/manifest.sha256` | PASSED | PLAN-AUDIT-20260726 | Verifies the initial audit only |
| EV-0002 | External-source audit | `SOURCE_REGISTER.md` plus `evidence/PLAN-AUDIT-20260726/manifest.sha256` | PASSED | PLAN-AUDIT-20260726 | Sources support planning choices, not implementation |
| EV-P0-CONTRACT | P0-W01, P0-W02, P0-W03, P0-W04, P0-W05, P0-W06, P0-W07, P0-W11; T-CONTRACT-002, T-CONTRACT-003, T-P0-003, T-P0-004, T-PLAN-001, T-PLAN-002 | `docs/evidence/P0-FINAL-AUDIT-20260727.md` plus accepted planning manifest, schemas, ADRs, traceability, cryptographic vector, and scenario/topology contracts | PASSED | e6c49e9 + local verification | Contract suites and final semantic reconciliation passed. B-001 remains explicitly non-blocking only for branding/submission claims. |
| EV-P0-ENV | P0-W08 / T-P0-001 | `evidence/P0-ENV-20260727/environment-manifest.md` | PASSED | 756f1b7 + local evidence | Dedicated host-only Ubuntu/Mininet/OVS smoke passed; does not verify control/enforcement |
| EV-P0-CTRL | P0-W09 / T-P0-002 | `docs/evidence/P0-FINAL-AUDIT-20260727.md` and `evidence/P0-CTRL-20260727/control-smoke-pass.md` | PASSED | BlockFire-Lab VM / e6c49e9 inputs | Raw OpenFlow barrier and scoped lifecycle smoke were rerun with exact command and source hashes; prior CLI-only attempt remains retained. |
| EV-P0-GIT | P0-W10 | `docs/evidence/P0-FINAL-AUDIT-20260727.md`; safe repository inspection and P0-only harness | PASSED | e6c49e9 + local verification | Bootstrap harness is committed; `make docs-check` passes T-PLAN-001 and recorded T-PLAN-002 reconciliation. |
| EV-P1-E2E | P1-W01..P1-W08; T-UNIT-001, T-AUD-001..003, T-E2E-001 | `docs/evidence/P1-REPLAY-20260727/final-audit-20260727.md`; local immutable bundle `runs/P1-REPLAY-20260727T151500Z/manifest.json` | PASSED | local working tree | 49 tests and a sealed golden replay passed, including edit/insert/delete/reorder, truncation, signature, unanchored-tail, and partial-write audit cases. Owner accepted P1 replay scope; the local CI receiver is not a deployed separate host. |
| EV-P2-NET | T-NET-001, T-NET-002, T-NET-003, T-NET-004, T-NET-005, T-NET-006, T-NET-007 | Safe network/enforcement bundle | NOT STARTED | — | P2 exit; T-NET-006 and T-NET-007 optional |
| EV-P3-ML | T-ML-001, T-ML-002, T-ML-003, T-ML-004 | Model evaluation bundle | NOT STARTED | — | No metric claims yet |
| EV-P4-POL | T-POL-001, T-POL-002 | Policy comparison bundle | NOT STARTED | — | No PPO claim yet |
| EV-P5-E2E | T-E2E-006 | Closed-loop dashboard/demo bundle | NOT STARTED | — | P5 exit |
| EV-P6-REL | T-REL-001, T-REL-002 | Release evidence bundle | NOT STARTED | — | Release gate |

## Evidence rules

- Evidence paths are immutable by run ID.
- A failed run is registered and retained.
- Sanitized release artifacts may be tracked; large/raw evidence remains outside Git with hashes and retrieval instructions.
- A screenshot alone is not sufficient evidence for a machine-verifiable claim.
