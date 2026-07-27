#!/usr/bin/env python3
"""T-P0-002: scoped direct-OVS control smoke for the dedicated VM only."""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path


BRIDGE = "bf-p0-smoke"
COOKIE_PREFIX = "0xb10cf10000000000"
COOKIE_MASK = "0xffffffff00000000"
METER = "3204448257"
FOREIGN_COOKIE = "0xf0e1d2c300000001"
OVS_SOCKET = f"/var/run/openvswitch/{BRIDGE}.mgmt"
ROOT = Path(__file__).resolve().parent


def run(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, check=check, text=True, capture_output=True)


def ofctl(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return run("ovs-ofctl", "-O", "OpenFlow13", *args, check=check)


def barrier() -> None:
    run(sys.executable, str(ROOT / "of13_barrier.py"), "--socket", OVS_SOCKET)


def flows() -> str:
    return ofctl("dump-flows", BRIDGE).stdout


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def preflight() -> None:
    require(sys.platform.startswith("linux"), "refusing non-Linux host")
    require(os.geteuid() == 0, "refusing without root inside the dedicated VM")
    require(os.environ.get("BLOCKFIRE_P0_LAB") == "1", "set BLOCKFIRE_P0_LAB=1 explicitly")
    routes = run("ip", "route").stdout.splitlines()
    require(not any(line.startswith("default ") for line in routes), "refusing VM with a default route")
    existing = run("ovs-vsctl", "list-br").stdout.split()
    require(BRIDGE not in existing, f"temporary bridge already exists: {BRIDGE}")


def cleanup() -> None:
    ofctl("del-flows", BRIDGE, f"cookie={COOKIE_PREFIX}/{COOKIE_MASK}", check=False)
    ofctl("del-meters", BRIDGE, f"meter={METER}", check=False)
    ofctl("del-flows", BRIDGE, f"cookie=0xf0e1d2c300000000/{COOKIE_MASK}", check=False)
    run("ovs-vsctl", "--if-exists", "del-br", BRIDGE, check=False)


def main() -> int:
    bridge_created = False
    try:
        preflight()
        run("ovs-vsctl", "add-br", BRIDGE)
        bridge_created = True
        ofctl("add-flow", BRIDGE, f"cookie={FOREIGN_COOKIE},table=20,priority=100,ip,actions=drop")
        ofctl("add-flow", BRIDGE, f"cookie={COOKIE_PREFIX[:-1]}1,table=10,priority=30000,ip,actions=drop")
        ofctl("add-meter", BRIDGE, f"meter={METER},kbps,band=type=drop,rate=1000")
        barrier()
        initial = flows()
        require(COOKIE_PREFIX[:-1] + "1" in initial and FOREIGN_COOKIE in initial, "initial flow inventory mismatch")
        require(METER in ofctl("dump-meters", BRIDGE).stdout, "owned meter missing")

        # TTL expiry is distinct from explicit rollback.
        ofctl("add-flow", BRIDGE, f"cookie={COOKIE_PREFIX[:-1]}2,table=10,priority=30001,hard_timeout=1,ip,nw_proto=1,actions=drop")
        barrier()
        time.sleep(2)
        barrier()
        require(COOKIE_PREFIX[:-1] + "2" not in flows(), "TTL-owned flow did not expire")

        # Repeated idempotent apply/revoke must leave no owned residue.
        for action_id in range(3, 103):
            cookie = f"0xb10cf100{action_id:08x}"
            ofctl("add-flow", BRIDGE, f"cookie={cookie},table=10,priority=30000,ip,actions=drop")
            barrier()
            require(cookie in flows(), f"owned flow missing after apply cycle {action_id}")
            ofctl("del-flows", BRIDGE, f"cookie={cookie}/0xffffffffffffffff")
            barrier()
            require(cookie not in flows(), f"owned flow stale after revoke cycle {action_id}")

        ofctl("del-flows", BRIDGE, f"cookie={COOKIE_PREFIX}/{COOKIE_MASK}")
        ofctl("del-meters", BRIDGE, f"meter={METER}")
        barrier()
        final = flows()
        require(COOKIE_PREFIX not in final, "BlockFire namespace survived cleanup")
        require(FOREIGN_COOKIE in final, "foreign sentinel did not survive scoped cleanup")
        require(METER not in ofctl("dump-meters", BRIDGE).stdout, "owned meter survived cleanup")
        print("T-P0-002: PASSED")
        return 0
    except Exception as exc:
        print(f"T-P0-002: FAILED — {exc}", file=sys.stderr)
        return 1
    finally:
        if bridge_created:
            cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
