# P0 Linux Reference Environment Manifest

**Evidence ID:** `EV-P0-ENV`  
**Work/test:** P0-W08 / T-P0-001  
**Captured:** 2026-07-27T11:31:58+0530  
**State:** `PASSED`

## Reference boundary

- VM: `BlockFire-Lab` (`81c858e3-be92-4ac0-9cb5-d1b6bd6a3837`)
- Hypervisor: Parallels Desktop on macOS
- Guest: Ubuntu 24.04.4 LTS; kernel `7.0.0-28-generic`; `aarch64`
- Resources: 4 vCPU, 8 GiB configured RAM, 62 GiB root volume (48 GiB free at capture)
- Adapter: Parallels `Host-Only`; guest address `10.37.129.3/24`
- Route table: only `10.37.129.0/24` through `enp0s5`; no default IPv4 route was present during capture.
- Guest Tools: installed (`26.4.0-57488`)

## Runtime versions

- Python: `3.12.3`
- Mininet: `2.3.0`
- Open vSwitch: `3.3.4` (DB schema `8.5.1`)
- `sudo -n true`: passed.

## Smoke procedure and result

1. `sudo mn --switch ovsbr --test pingall`
2. Result: `0% dropped (2/2 received)`; Mininet stopped its temporary hosts, links, and switch.
3. `sudo mn -c` in the dedicated VM completed after the smoke.

This proves only the selected Linux/Mininet/OVS handshake required by T-P0-001. It does not prove the BlockFire topology, no-egress preflight for attacker namespaces, project-owned OVS cleanup, a control path, or enforcement behavior; those remain P0-W09/P0-W06 work.
