"""Bounded, manifest-resolved traffic generators for an already-armed lab.

The implementation intentionally uses Python sockets instead of shell tools:
there is no user-controlled command string, target address, tool flag, or
credential.  It must be invoked only after ``LabPreflight.require_passed``.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
from subprocess import PIPE
from typing import Any, Protocol

from .safety import KillSwitch, LabSafetyError
from .scenarios import ScenarioRunPlan


_GENERATOR_SCRIPT = r'''
import json, socket, sys, time
c = json.loads(sys.argv[1])
started = time.time(); sent = 0; failures = 0; events = []
interval = c["duration_s"] / c["event_count"]
for event in range(c["event_count"]):
    if time.time() - started >= c["duration_s"]:
        break
    planned = started + (event * interval)
    observed = time.time(); succeeded = False
    try:
        if c["protocol"] == "udp":
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(1.0)
            s.sendto(("BF-LAB-" + str(event)).encode(), (c["target_ipv4"], c["port"]))
        else:
            s = socket.create_connection((c["target_ipv4"], c["port"]), timeout=1.0)
            # Dummy lab services may ignore this request.  It contains no
            # credential, exploit payload, or data outside the manifest cap.
            s.sendall(("GET /blockfire-lab/%d HTTP/1.0\\r\\nHost: lab\\r\\n\\r\\n" % event).encode())
        s.close(); sent += 1; succeeded = True
    except OSError:
        failures += 1
    events.append({"event_id": "%s-%d" % (c["event_prefix"], event),
                   "planned_start": planned, "observed_end": time.time(), "sent": succeeded})
    time.sleep(interval)
print(json.dumps({"generator_exit_state": "COMPLETED", "sent_count": sent,
                  "failure_count": failures, "observed_end": time.time(), "events": events}))
'''


class _Host(Protocol):
    def popen(self, *args: Any, **kwargs: Any) -> Any: ...


class _Network(Protocol):
    def get(self, name: str) -> _Host: ...


@dataclass(slots=True)
class RunningGenerator:
    source_id: str
    plan: ScenarioRunPlan
    process: Any

    def collect(self, timeout_s: float | None = None) -> dict[str, Any]:
        stdout, stderr = self.process.communicate(timeout=timeout_s)
        if self.process.returncode != 0:
            raise LabSafetyError(f"scenario generator {self.source_id} failed: {stderr!r}")
        try:
            result = json.loads(stdout.strip().splitlines()[-1])
        except (IndexError, json.JSONDecodeError) as exc:
            raise LabSafetyError(f"scenario generator {self.source_id} emitted invalid ground truth") from exc
        if not {"generator_exit_state", "observed_end", "events"} <= set(result):
            raise LabSafetyError("ground-truth result missing mandatory generator fields")
        events = [self._ground_truth_event(event, result) for event in result["events"]]
        required = set(self.plan.ground_truth["required_fields"])
        if any(not required <= set(event) for event in events):
            raise LabSafetyError("ground-truth event does not satisfy its manifest-required fields")
        return {"scenario_id": self.plan.scenario_id, "source_id": self.source_id, "events": events, **result}

    def _ground_truth_event(self, event: dict[str, Any], result: dict[str, Any]) -> dict[str, Any]:
        record: dict[str, Any] = {
            **event,
            "scenario_id": self.plan.scenario_id,
            "source_id": self.source_id,
            "target_id": self.plan.logical_target_id,
            "service_id": self.plan.logical_target_id,
            "seed": self.plan.seed,
            "generator_exit_state": result["generator_exit_state"],
            "protocol": self.plan.protocol,
            "port": self.plan.port,
            "attempt_id": event["event_id"],
            "outcome": "FAILED_DUMMY" if self.plan.scenario_id == "S-CREDENTIAL-FAIL" else "LAB_ATTEMPT",
            "sent_rate_pps": self.plan.rate_pps,
            "sent_count": 1 if event["sent"] else 0,
            "transfer_or_query_id": event["event_id"],
            "synthetic_payload": f"BF-LAB-SYNTHETIC-{event['event_id']}",
            "beacon_schedule": event["planned_start"],
        }
        return record


class ScenarioGenerator:
    """Starts only pre-resolved, rate/duration/event-capped plan instances."""

    def start(self, network: _Network, plan: ScenarioRunPlan, kill_switch: KillSwitch) -> tuple[RunningGenerator, ...]:
        if plan.rate_pps <= 0 or plan.duration_s <= 0 or plan.rate_pps * plan.duration_s > plan.max_events:
            raise LabSafetyError("refusing an unbounded scenario plan")
        event_count = plan.rate_pps * plan.duration_s
        base, remainder = divmod(event_count, len(plan.source_ids))
        generators: list[RunningGenerator] = []
        for index, source_id in enumerate(plan.source_ids):
            source_events = base + (1 if index < remainder else 0)
            if source_events == 0:
                continue
            config = {
                "protocol": plan.protocol,
                "target_ipv4": plan.target_ipv4,
                "port": plan.port,
                "duration_s": plan.duration_s,
                "event_count": source_events,
                "event_prefix": f"{plan.scenario_id}-{source_id}",
            }
            process = network.get(source_id).popen(
                ["python3", "-c", _GENERATOR_SCRIPT, json.dumps(config, sort_keys=True)], stdout=PIPE, stderr=PIPE, text=True
            )
            kill_switch.register_generator_pid(process.pid)
            generators.append(RunningGenerator(source_id, plan, process))
        return tuple(generators)
