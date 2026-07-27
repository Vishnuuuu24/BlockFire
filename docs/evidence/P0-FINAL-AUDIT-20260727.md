# P0 Final Audit and Reproducibility Record

**Evidence:** `EV-P0-CONTRACT`, `EV-P0-GIT`, `EV-P0-CTRL`  
**Verification:** `VER-P0-FINAL-01`  
**State:** `PASSED`

## Re-run control evidence

At `2026-07-27T14:01:29+0530`, the dedicated `BlockFire-Lab` Ubuntu VM was
accessed through its local Parallels current-user session. The VM has only the
host-only `10.37.129.0/24` route. The following command was run with the
operator-authorized guest sudo credential:

```text
BLOCKFIRE_P0_LAB=1 python3 tools/p0_control_smoke.py
```

It returned `T-P0-002: PASSED`. The run used the isolated temporary bridge
`bf-p0-smoke`; it exercised the raw OpenFlow 1.3 barrier helper, owned
flow/meter add/delete, hard-timeout expiry, 100 acknowledged add/revoke
cycles, foreign-flow survival, and teardown. No host firewall, production
bridge, or traffic generator was touched.

The working repository revision was `e6c49e9b55cd6788b2b053d1d154b7946052a2cd`.
The exact source-input hashes were:

```text
dd61f586302960026e73ee4876b9d01974094c17a61e53ae7dd367cf592254ab  tools/p0_control_smoke.py
5821b81ac29667c01ab73a07247fc26d11d15ecaa784f37cef259509da29299e  tools/of13_barrier.py
```

## T-PLAN-002 semantic reconciliation

- The P0 topology manifest names `sw-core` as the only PEP. ADR-006's
  `s_core` text was a reference proposal, not the accepted manifest identity;
  P2 code must use `sw-core`.
- B-001 remains `MONITORING` and blocks only SIH branding/submission claims.
  P0-W01 is accepted on the already owner-approved conservative wording:
  BlockFire makes no official SIH 2026 assignment or organizer-statement
  claim.
- Earlier P0 evidence rows describing the bootstrap as uncommitted and the
  control smoke as narrative-only are superseded by this record. The checkout
  is now committed at the revision above and the privileged procedure was
  rerun with command, environment, result, and input hashes.
- The accepted ADR-001 through ADR-009, requirements, phase contracts, and
  P0 ledger rows were reviewed against their named authorities. No remaining
  P0-only contradiction was found. ADR-010 is a separate P2 proposed decision
  and does not alter P0's frozen replay contract.

## Boundaries

This audit does not close B-001, prove any live P2 action, or change P1/P2
claims. It closes only the P0 contract/bootstrap/control reproducibility gaps.
