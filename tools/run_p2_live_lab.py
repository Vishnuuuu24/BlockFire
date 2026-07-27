#!/usr/bin/env python3
"""Execute the bounded P2 live-lab verification on the dedicated Linux VM.

It requires explicit arming and never accepts an arbitrary address, command,
or scenario parameter.  Generated PCAP/evidence stays under ``--run-root``
outside Git; a passing result is evidence for review, not phase acceptance.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict
from datetime import UTC, datetime
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import signal
import subprocess
import sys
import time
from uuid import uuid4


ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "src")]

from blockfire.contracts.policy import PolicyAction  # noqa: E402
from blockfire.flow.packets import read_pcap_packets  # noqa: E402
from blockfire.lab.capture import OvsMirrorCapture, extract_ipv4_classic_pcap, reconcile_counters  # noqa: E402
from blockfire.lab.generators import ScenarioGenerator  # noqa: E402
from blockfire.lab.live import BarrierAwareOvsRunner, LiveLabError, install_baseline_pipeline, tcp_connect_probe, throughput_kbps  # noqa: E402
from blockfire.lab.safety import KillSwitch, LabPreflight, LabSafetyError, OvsOwnedCleanup, OwnedObjectRegistry, PreflightConfig  # noqa: E402
from blockfire.lab.scenarios import ScenarioCatalogue, ScenarioRequest  # noqa: E402
from blockfire.lab.topology import LabTopology, TopologyManifest  # noqa: E402
from blockfire.runtime.ovs_enforcement import OvsEnforcementRequest, OvsEnforcer, OvsMatch, ProbeOutcome  # noqa: E402


def _write_json(path: Path, value: object) -> None:
    path.write_text(json.dumps(value, default=str, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")


def _hash(path: Path) -> str:
    digest = sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _revision() -> str:
    completed = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True, capture_output=True, check=False)
    return completed.stdout.strip() if completed.returncode == 0 else "UNCOMMITTED_WORKTREE"


def _source_inventory() -> list[dict[str, str]]:
    """Hash the exact code/configuration material used by this live attempt."""
    paths: list[Path] = []
    for relative in ("src/blockfire", "contracts/lab", "tools/of13_barrier.py", "tools/run_p2_live_lab.py"):
        candidate = ROOT / relative
        if candidate.is_file():
            paths.append(candidate)
        elif candidate.is_dir():
            paths.extend(path for path in candidate.rglob("*") if path.is_file() and "__pycache__" not in path.parts)
    return [{"path": str(path.relative_to(ROOT)), "sha256": _hash(path)} for path in sorted(paths)]


def _require_armed() -> None:
    if sys.platform != "linux" or os.geteuid() != 0:
        raise LiveLabError("run only as root inside the dedicated Linux VM")
    if os.environ.get("BLOCKFIRE_P2_LAB") != "1":
        raise LiveLabError("set BLOCKFIRE_P2_LAB=1 explicitly to arm the isolated lab")


def _management_probe(address: str) -> None:
    result = subprocess.run(["ping", "-c", "1", "-W", "1", address], text=True, capture_output=True, check=False)
    if result.returncode != 0:
        raise LiveLabError("host-only management probe failed")


def _router_routes(network: object) -> list[dict[str, object]]:
    raw = network.get("bf-router").cmd("ip -j route")  # type: ignore[attr-defined]
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise LiveLabError("router route output was not JSON") from exc


def _stop_processes(processes: tuple[object, ...]) -> None:
    for process in processes:
        if process.poll() is None:
            process.terminate()
    for process in processes:
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--management-interface", required=True)
    parser.add_argument("--management-cidr", required=True)
    parser.add_argument("--management-probe-ip", required=True)
    parser.add_argument("--run-root", type=Path, required=True)
    parser.add_argument("--profile", default="minimal", choices=("minimal", "scale_12_protected_3_external"))
    args = parser.parse_args()

    network = None
    services: tuple[object, ...] = ()
    capture = None
    cleanup = None
    before = None
    run_dir: Path | None = None
    results: dict[str, object] = {"state": "FAILED"}
    try:
        _require_armed()
        if not args.run_root.is_absolute():
            raise LiveLabError("--run-root must be an absolute runtime directory outside Git")
        run_dir = args.run_root / f"P2-LIVE-{datetime.now(UTC):%Y%m%dT%H%M%SZ}-{uuid4().hex[:8]}"
        run_dir.mkdir(parents=True, exist_ok=False)
        (run_dir / "artifacts").mkdir()
        _write_json(run_dir / "command.json", {"argv": sys.argv, "armed": True})
        _write_json(run_dir / "environment.json", {
            "platform": platform.platform(), "python": sys.version, "repository_revision": _revision(),
            "source_inventory": _source_inventory(),
        })
        manifest = TopologyManifest.load()
        preflight = LabPreflight(PreflightConfig(args.management_interface, manifest.lab_cidrs, args.management_cidr))
        environment = preflight.run(require_bridge=False)
        environment.require_passed()
        _management_probe(args.management_probe_ip)
        _write_json(run_dir / "environment-preflight.json", {"passed": environment.passed, "report_hash": environment.report_hash, "checks": [asdict(item) for item in environment.checks]})

        topology = LabTopology(manifest, args.profile)
        network = topology.start()
        services = topology.start_dummy_services(network)
        time.sleep(0.25)
        live = preflight.run(require_bridge=True)
        live.require_passed()
        router_check = preflight.check_router_namespace_routes(_router_routes(network))
        if not router_check.passed:
            raise LiveLabError(router_check.detail)

        registry = OwnedObjectRegistry(run_dir / "config" / "owned-objects.json")
        runner = BarrierAwareOvsRunner(ROOT)
        install_baseline_pipeline(runner)
        cleanup = OvsOwnedCleanup(registry)
        # Sentinel is deliberately foreign to the BlockFire namespace and does
        # not match a manifest endpoint; cleanup verification must preserve it.
        sentinel = subprocess.run(["ovs-ofctl", "-O", "OpenFlow13", "add-flow", "sw-core", "cookie=0xf0e1d2c300000001,table=20,priority=2,ip,nw_src=10.77.255.254,actions=NORMAL"], text=True, capture_output=True, check=False)
        if sentinel.returncode != 0:
            raise LiveLabError("unable to create foreign-object sentinel")
        capture = OvsMirrorCapture(registry)
        capture.install()
        raw_pcap_path = run_dir / "artifacts" / "clone-all.pcap"
        ipv4_pcap_path = run_dir / "artifacts" / "clone-ipv4.pcap"
        capture.start(raw_pcap_path)
        before = cleanup.snapshot()

        catalogue = ScenarioCatalogue.load()
        plan = catalogue.resolve(ScenarioRequest("S-BENIGN-MIXED", "dmz_web_http", seed=1, bounded_rate_pps=5, bounded_duration_s=3, demo_mode=True))
        decision_gate = run_dir / "config" / "decision-gate"
        kill_switch = KillSwitch(cleanup, decision_gate)
        decision_gate.parent.mkdir(parents=True, exist_ok=True)
        decision_gate.write_text("ENABLED\n", encoding="ascii")
        generators = ScenarioGenerator().start(network, plan, kill_switch)
        ground_truth = [generator.collect(timeout_s=8.0) for generator in generators]

        source, destination, port = "att1", "10.77.10.11", 80
        if not tcp_connect_probe(network, source_id=source, target_ipv4=destination, port=port):
            raise LiveLabError("baseline allowed EXT-to-DMZ probe did not pass")
        baseline_kbps = throughput_kbps(network, source_id=source, target_ipv4=destination, port=port)
        if baseline_kbps <= 0:
            raise LiveLabError("baseline throughput probe produced no traffic")

        match = OvsMatch("10.77.40.11", destination, "tcp", destination_port=port)
        def effect_probe(request: OvsEnforcementRequest) -> ProbeOutcome:
            if request.action is PolicyAction.BLOCK:
                return ProbeOutcome(not tcp_connect_probe(network, source_id=source, target_ipv4=destination, port=port), "BLOCK connectivity probe")
            if request.action is PolicyAction.RATE_LIMIT:
                measured = throughput_kbps(network, source_id=source, target_ipv4=destination, port=port)
                # The bound is intentionally generous for VM scheduler/meter
                # granularity, but still requires a material measured effect.
                limit = request.rate_kbps or 0
                ok = measured > 0 and measured <= max(limit * 1.75, baseline_kbps * 0.75)
                return ProbeOutcome(ok, f"RATE_LIMIT measured_kbps={measured:.3f},baseline_kbps={baseline_kbps:.3f}")
            return ProbeOutcome(tcp_connect_probe(network, source_id=source, target_ipv4=destination, port=port), "ALLOW connectivity probe")

        enforcer = OvsEnforcer(runner=runner, probe=effect_probe, ownership_sink=registry, lab_mode=True)
        block = enforcer.apply(
            OvsEnforcementRequest(
                decision_id=uuid4(), correlation_id=uuid4(), action_id=uuid4(),
                action=PolicyAction.BLOCK, ttl_seconds=15, match=match,
            )
        )
        if block.verified_state.value != "VERIFIED":
            raise LiveLabError(f"BLOCK did not verify: {block.error_code}")
        block_revoke = enforcer.revoke(block.action_id)
        if block_revoke is None or block_revoke.verified_state.value != "VERIFIED" or not tcp_connect_probe(network, source_id=source, target_ipv4=destination, port=port):
            raise LiveLabError("BLOCK revoke did not restore allowed connectivity")
        rate = enforcer.apply(
            OvsEnforcementRequest(
                decision_id=uuid4(), correlation_id=uuid4(), action_id=uuid4(),
                action=PolicyAction.RATE_LIMIT, ttl_seconds=15, match=match,
                rate_kbps=256, burst_kbps=128,
            )
        )
        if rate.verified_state.value != "VERIFIED":
            raise LiveLabError(f"RATE_LIMIT did not verify: {rate.error_code}")
        rate_revoke = enforcer.revoke(rate.action_id)
        if rate_revoke is None or rate_revoke.verified_state.value != "VERIFIED":
            raise LiveLabError("RATE_LIMIT revoke did not verify")
        _management_probe(args.management_probe_ip)

        # Let the bounded probes and capture writer quiesce before ending the
        # accounting interval; a shutdown race is recorded as degradation,
        # never silently forgiven.
        time.sleep(0.5)
        capture_summary = capture.stop()
        (run_dir / "artifacts" / "tcpdump-summary.txt").write_text(capture_summary, encoding="utf-8")
        ipv4_pcap_packets = extract_ipv4_classic_pcap(raw_pcap_path, ipv4_pcap_path)
        extracted = len(read_pcap_packets(ipv4_pcap_path))
        counters = None
        for _attempt in range(4):
            capture_barrier = runner.run(("ovs-ofctl", "-O", "OpenFlow13", "barrier", "sw-core"))
            if capture_barrier.returncode != 0:
                raise LiveLabError("capture counter barrier failed")
            # OVS datapath statistics can be published just behind the packet
            # path.  This bounded, ordered settle interval is evidence-visible;
            # it is not a tolerance for an eventual mismatch.
            time.sleep(0.25)
            counters = capture.counters(raw_pcap_path, ipv4_pcap_packets=ipv4_pcap_packets, extracted_packets=extracted)
            if counters.ovs_capture_tx_packets == counters.pcap_packets:
                break
        if counters is None:  # pragma: no cover - defensive type narrowing
            raise LiveLabError("capture counters were not collected")
        reconciliation = reconcile_counters(counters)
        results["capture_reconciliation"] = reconciliation.as_dict()
        if reconciliation.capture_degraded:
            raise LiveLabError(f"capture reconciliation degraded: {','.join(reconciliation.reason_codes)}")
        cleanup.cleanup()
        after = cleanup.snapshot()
        _write_json(run_dir / "cleanup-snapshots.json", {"before": asdict(before), "after": asdict(after)})
        cleanup.verify_cleanup(before, after)
        results = {"state": "PASSED", "profile": args.profile, "scenario_ground_truth": ground_truth,
                   "baseline_kbps": baseline_kbps, "block": asdict(block), "block_revoke": asdict(block_revoke),
                   "rate_limit": asdict(rate), "rate_revoke": asdict(rate_revoke), "capture_reconciliation": reconciliation.as_dict(),
                   "router_preflight": asdict(router_check)}
    except Exception as exc:
        results["error"] = str(exc)
    finally:
        if capture is not None:
            try: capture.stop()
            except Exception: pass
        if cleanup is not None and before is not None:
            try:
                cleanup.cleanup()
                final_snapshot = cleanup.snapshot()
                if run_dir is not None:
                    _write_json(run_dir / "cleanup-final-snapshot.json", asdict(final_snapshot))
                cleanup.verify_cleanup(before, final_snapshot)
            except Exception as cleanup_error:
                results["cleanup_error"] = str(cleanup_error)
        _stop_processes(services)
        if network is not None:
            network.stop()
        if run_dir is not None:
            _write_json(run_dir / "results.json", results)
            files = [path for path in run_dir.rglob("*") if path.is_file() and path.name != "manifest.json"]
            _write_json(run_dir / "manifest.json", {"schema": "BlockFireP2LiveEvidenceV1", "files": [{"path": str(path.relative_to(run_dir)), "sha256": _hash(path)} for path in sorted(files)]})
    print(json.dumps(results, default=str, sort_keys=True))
    return 0 if results.get("state") == "PASSED" else 1


if __name__ == "__main__":
    raise SystemExit(main())
