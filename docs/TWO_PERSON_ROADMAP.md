# Current Two-Person Parallel Roadmap

This map assumes two active developers but contains no person-hour or fixed-week estimate. Replace `Developer A/B` with names when known.

## Shared start

Both developers review and accept P0 contracts. No parallel implementation begins before the schema, split, safety, and enforcement boundaries agree.

## Parallel map

| Phase | Developer A — Intelligence and evidence | Developer B — Runtime and enforcement | Integration gate |
|---|---|---|---|
| P0 | Data/schema/split and claim review | Linux/direct-OVS/safety smoke | Accepted schemas and environment |
| P1 | Feature extractor, fixtures, stub evidence | Replay orchestrator, null enforcer, audit writer | Golden replay E2E |
| P2/P3 | Dataset manifests, detector/anomaly/context evaluation | Topology, mirror, scenarios, OVS enforcer | Same live/replay flow contract |
| P4 | Deterministic and cost-sensitive policy baselines; optional simulator/PPO | Enforcement-cost model, action-effect validation, policy integration | Untouched-scenario policy report |
| P5 | Model/policy evidence API and dashboard views | Runtime/control/audit APIs, WebSocket, safe tamper job | Full integrated demo |
| P6 | Model/claim/evidence audit | Fresh setup, safety, E2E, cleanup audit | Release gate and independent cross-review |
| P7 | Optional research/model extensions | Optional Fabric/IPFS/runtime adapter | Core release remains unchanged |

## Cross-review

- Developer A reviews enforcement semantics and system measurements.
- Developer B reviews split provenance, model claims, and dashboard metric labels.
- Both reproduce the other lane’s primary acceptance command before release.

## Merge order

1. Contracts and fixtures
2. Producer implementation
3. Consumer implementation
4. Contract/integration tests
5. Evidence and status

Avoid long-lived branches that independently redefine the same schema.
