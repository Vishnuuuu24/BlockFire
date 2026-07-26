# Gate-Driven Phase Plan

Phases are dependency-ordered, not calendar- or staffing-based. Contributor count changes assignment, not architecture.

| Phase | Objective | Mandatory exit evidence |
|---|---|---|
| P0 | Contract, provenance, safety, and environment freeze | Approved ADRs, schemas, requirements, official challenge provenance, Linux smoke evidence |
| P1 | Deterministic replay vertical slice | Golden PCAP → flow → deterministic decision → null enforcement → verified audit |
| P2 | Safe live network and OVS enforcement | Isolated topology, mirrored capture, safe scenarios, verified ALLOW/BLOCK/RATE/rollback and foreign-object survival |
| P3 | Threat and access-context intelligence | Grouped data manifests, calibrated known detector, anomaly/OOD proxy, context verdict |
| P4 | Policy comparison and optional learning | Tuned deterministic/contextual comparison; PPO only if transition gate passes |
| P5 | API, dashboard, and integrated demonstration | Protected controls, live UI, explanation, safe tamper demo, full scenario |
| P6 | Verification and hackathon release | Fresh-environment reproduction, sealed metrics, claims accepted, backup demo |
| P7 | Optional distributed evidence and future innovation | Two-organization Fabric proof, optional encrypted/pinned IPFS, or documented deferral |

## Critical path

```mermaid
flowchart LR
    P0["P0 Contracts"] --> P1["P1 Replay Slice"]
    P1 --> P2["P2 Live Enforcement"]
    P1 --> P3["P3 Intelligence"]
    P2 --> P4["P4 Policy"]
    P3 --> P4
    P1 --> P5["P5 Product and UI"]
    P2 --> P5
    P3 --> P5
    P4 --> P6["P6 Release"]
    P5 --> P6
    P6 --> P7["P7 Optional Innovation"]
```

P2 and P3 are the primary parallel branches. P5 API/UI work may begin against accepted P1 contracts while P4 policy comparison proceeds, but P4 and P5 must both be accepted before P6. P7 never blocks P6.

## Core milestone interpretation

The first defensible integrated milestone is P5 accepted. It is called the **core vertical slice**, not “50% complete,” because percentage labels hide dependency and evidence state.
