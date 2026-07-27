# P0 Direct-OVS Control Smoke Attempt

**Evidence ID:** `EV-P0-CTRL`  
**Work/test:** P0-W09 / T-P0-002  
**Captured:** 2026-07-27  
**State:** `FAILED`

## Preflight

- Reference VM: `BlockFire-Lab`, Parallels host-only adapter.
- Route table contained only `10.37.129.0/24`; no default route was present.
- `sudo -n` succeeded. Open vSwitch was 3.3.4 and `ovs-ofctl -O OpenFlow13` supported OpenFlow 1.3.
- `ovs-vsctl list-br` was empty before the run.

## Scoped temporary-bridge result

The run created only `bf-p0-smoke`, a temporary BlockFire-owned bridge. It then:

1. added a foreign-namespace sentinel flow in table 20;
2. added a BlockFire-cookie flow (`0xb10cf10000000001`) in table 10 and a BlockFire-namespaced meter (`3204448257`);
3. confirmed both objects by dump;
4. deleted only the BlockFire cookie namespace and meter;
5. confirmed the foreign sentinel remained while all BlockFire test objects were gone; and
6. removed the temporary bridge. `ovs-vsctl list-br` was empty after cleanup.

No traffic generator, host firewall, existing bridge, or existing OVS object was touched.

## Unmet assertion

`ovs-ofctl -O OpenFlow13 barrier bf-p0-smoke` returned `unknown command 'barrier'`. This CLI cannot provide the required OpenFlow barrier reply. The run therefore does **not** pass T-P0-002 and does not establish the direct-control path as accepted. The follow-up must use a narrow raw OpenFlow client or another accepted mechanism that records a real barrier reply, then repeat the full 100-cycle/TTL/rollback test.
