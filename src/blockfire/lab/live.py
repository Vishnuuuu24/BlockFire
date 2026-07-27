"""Bounded P2 live-lab orchestration helpers (Linux VM only)."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import time
from typing import Any

from blockfire.runtime.ovs_enforcement import CommandResult as OvsCommandResult
from blockfire.runtime.ovs_enforcement import OvsCommandRunner, OPENFLOW_VERSION

from .safety import CORE_BRIDGE, LabSafetyError


class LiveLabError(LabSafetyError):
    """A required live-lab operation did not prove its expected effect."""


class BarrierAwareOvsRunner(OvsCommandRunner):
    """Maps the adapter's barrier operation to the narrow raw OF13 client."""

    def __init__(self, repository_root: Path, *, timeout_s: float = 10.0) -> None:
        self.repository_root = repository_root
        self.timeout_s = timeout_s

    def run(self, args: tuple[str, ...]) -> OvsCommandResult:
        if args[:4] == ("ovs-ofctl", "-O", OPENFLOW_VERSION, "barrier"):
            bridge = args[4] if len(args) == 5 else ""
            if bridge != CORE_BRIDGE:
                return OvsCommandResult(args, 127)
            command = (sys.executable, str(self.repository_root / "tools" / "of13_barrier.py"), "--socket", f"/var/run/openvswitch/{bridge}.mgmt")
        else:
            command = args
        try:
            completed = subprocess.run(command, text=True, capture_output=True, check=False, timeout=self.timeout_s)
        except (OSError, subprocess.SubprocessError):
            return OvsCommandResult(args, 127)
        return OvsCommandResult(args, completed.returncode, completed.stdout, completed.stderr)


def install_baseline_pipeline(runner: OvsCommandRunner, *, bridge: str = CORE_BRIDGE) -> None:
    """Install the fixed table-0 -> table-10 -> table-20 pipeline on a new lab bridge.

    ARP is deliberately not matched by the mitigation rule and follows the
    default path.  The bridge is freshly created by Mininet; this helper never
    deletes or replaces existing flows.
    """
    if bridge != CORE_BRIDGE:
        raise LiveLabError("baseline pipeline may target only the manifest core bridge")
    flows = (
        f"table=0,priority=1,actions=goto_table:10",
        f"table=10,priority=0,actions=goto_table:20",
        f"table=20,priority=0,actions=NORMAL",
    )
    for flow in flows:
        result = runner.run(("ovs-ofctl", "-O", OPENFLOW_VERSION, "add-flow", bridge, flow))
        if result.returncode != 0:
            raise LiveLabError("baseline pipeline installation failed")
    barrier = runner.run(("ovs-ofctl", "-O", OPENFLOW_VERSION, "barrier", bridge))
    if barrier.returncode != 0:
        raise LiveLabError("baseline pipeline barrier failed")


_CONNECT_SCRIPT = r'''
import json, socket, sys, time
c=json.loads(sys.argv[1]); started=time.monotonic()
try:
 s=socket.create_connection((c["ip"], c["port"]), timeout=c["timeout"]); s.sendall(b"BF-LAB-PROBE"); data=s.recv(64); s.close()
 print(json.dumps({"ok": bool(data), "elapsed_s": time.monotonic()-started}))
except OSError:
 print(json.dumps({"ok": False, "elapsed_s": time.monotonic()-started}))
'''

_THROUGHPUT_SCRIPT = r'''
import json, socket, sys, time
c=json.loads(sys.argv[1]); started=time.monotonic(); received=0
try:
 s=socket.create_connection((c["ip"], c["port"]), timeout=2.0); s.settimeout(2.0)
 payload=b"x"*8192; end=started+c["duration_s"]; interval=(len(payload)*8)/(c["offered_kbps"]*1000)
 while time.monotonic() < end:
  iteration_started=time.monotonic()
  try:
   s.sendall(payload); received += len(s.recv(len(payload)))
  except OSError: break
  remaining=interval-(time.monotonic()-iteration_started)
  if remaining > 0: time.sleep(remaining)
 s.close()
except OSError: pass
elapsed=max(time.monotonic()-started, 0.001)
print(json.dumps({"received_bytes": received, "elapsed_s": elapsed, "kbps": (received*8)/(elapsed*1000)}))
'''


def _host_json(host: Any, script: str, config: dict[str, object], *, timeout_s: float) -> dict[str, object]:
    process = host.popen(["python3", "-c", script, json.dumps(config, sort_keys=True)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        stdout, _stderr = process.communicate(timeout=timeout_s)
    except subprocess.TimeoutExpired as exc:
        process.kill()
        raise LiveLabError("bounded lab probe timed out") from exc
    if process.returncode != 0:
        detail = _stderr.strip().replace("\n", " ")[:240]
        raise LiveLabError(f"lab probe process failed: {detail or 'no stderr'}")
    try:
        return json.loads(stdout.strip().splitlines()[-1])
    except (IndexError, json.JSONDecodeError) as exc:
        raise LiveLabError("lab probe emitted invalid JSON") from exc


def tcp_connect_probe(network: Any, *, source_id: str, target_ipv4: str, port: int) -> bool:
    result = _host_json(network.get(source_id), _CONNECT_SCRIPT, {"ip": target_ipv4, "port": port, "timeout": 2.0}, timeout_s=5.0)
    return bool(result["ok"])


def throughput_kbps(network: Any, *, source_id: str, target_ipv4: str, port: int, duration_s: int = 3, offered_kbps: int = 1024) -> float:
    if not 1 <= duration_s <= 5:
        raise LiveLabError("throughput probe duration must stay within 1..5 seconds")
    if not 128 <= offered_kbps <= 4096:
        raise LiveLabError("throughput offered rate must stay within 128..4096 kbps")
    result = _host_json(network.get(source_id), _THROUGHPUT_SCRIPT, {"ip": target_ipv4, "port": port, "duration_s": duration_s, "offered_kbps": offered_kbps}, timeout_s=duration_s + 5.0)
    return float(result["kbps"])
