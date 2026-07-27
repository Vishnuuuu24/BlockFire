# P0 Direct-OVS Control Smoke

**Evidence ID:** `EV-P0-CTRL`  
**Work/test:** P0-W09 / T-P0-002  
**State:** `PASSED`

Run in the dedicated host-only `BlockFire-Lab` VM with no default route. The raw local OpenFlow 1.3 client completed the Hello/features handshake and received a real Barrier Reply from the temporary bridge management socket.

The smoke then passed: BlockFire-cookie flow and meter add/delete, TTL expiry, 100 acknowledged add/revoke cycles, foreign-namespace flow survival, scoped cleanup, and final empty OVS bridge inventory. No existing bridge, host firewall, scenario generator, or attack traffic was touched.
