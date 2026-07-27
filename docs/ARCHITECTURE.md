# Corrected Architecture

## System boundary

BlockFire has two execution modes:

- **Replay:** deterministic processing of recorded PCAP/flow fixtures using `NullEnforcer`; required for CI and evaluation.
- **Live lab:** isolated Linux Mininet/OVS topology with real capture and OVS enforcement; never run against an uncontrolled network.

## Logical flow

```mermaid
flowchart LR
    A["Mininet scenario or PCAP"] --> B["Capture and bidirectional flow assembler"]
    B --> C["FlowFeaturesV1"]
    C --> D["Known-attack detector"]
    C --> E["Benign-trained anomaly detector"]
    C --> F["Access-context engine"]
    G["Asset registry"] --> H["Policy context"]
    D --> H
    E --> H
    F --> H
    H --> I["Deterministic policy or admitted learned policy"]
    I --> J["Enforcer interface"]
    J --> K["OVS policy-enforcement point"]
    I --> L["Canonical audit writer"]
    J --> L
    L --> M["API and WebSocket"]
    M --> N["Dashboard"]
    L --> O["Signed external checkpoint store"]
```

## Corrected contracts

### Flow timing

- A flow is emitted every one second.
- Each emission summarizes up to the latest five seconds of packets.
- A flow expires after a configured idle timeout.
- `decision_latency` begins when the snapshot is emitted, not when the first packet arrived.
- `time_to_first_decision` is measured separately from first observed packet to first enforced decision.

### Flow identity and direction

- The originator is the TCP SYN sender when available; otherwise it is the sender of the first observed packet.
- The responder is the opposite endpoint.
- Subsequent reverse packets update backward counters.
- `conversation_key_id` groups tuple reuse within one capture:
  `SHA256(JCS({capture_id, protocol, originator_ip, originator_port, responder_ip, responder_port}))`.
- The assembler increments `flow_instance_seq` whenever it sees a new TCP SYN after termination/reset, a tuple reappears after idle expiry, or a replay boundary explicitly starts a new instance.
- `flow_instance_id` identifies that specific conversation lifetime:
  `SHA256(JCS({conversation_key_id, flow_instance_seq, first_observed_utc}))`.
- `snapshot_id` identifies one emission:
  `SHA256(JCS({flow_instance_id, window_start_utc, window_end_utc, emission_seq, schema_version}))`.
- JCS means RFC 8785 canonical JSON bytes; raw string concatenation is prohibited.
- ICMP has null ports and typed ICMP metadata. TCP midstream/UDP/ICMP flows may use first-observed direction and carry `direction_inferred=true`.
- These hashes are identifiers, not authentication tokens.

### Evidence separation

`ThreatVerdict` contains:

- calibrated probability of any known attack;
- known class probabilities and predicted known class;
- anomaly score and anomaly threshold state;
- model and transform versions.

`AccessContextVerdict` contains:

- identity confidence;
- device posture confidence;
- behavior deviation;
- network-context risk;
- signal timestamps and reason codes.

`AssetContext` contains criticality and service sensitivity. It does not contribute to “trust.”

`PolicyDecision` consumes all three and records its policy version, rule/reason path, action, TTL, and confidence if meaningful.

### NIST component mapping

- **Policy Engine (PE):** deterministic or admitted learned decision policy.
- **Policy Administrator (PA):** enforcement adapter that converts an accepted `PolicyDecision` into scoped OVS changes, manages TTL/revocation, and records results.
- **Policy Enforcement Point (PEP):** OVS tables/meters at the core/zone boundary.

The names indicate architectural alignment; seeded identity/device evidence remains simulated.

### Policy path

1. Safety overrides: management and control traffic cannot be quarantined by the learned path.
2. Deterministic policy: versioned decision table and cost function.
3. Optional learned policy:
   - cost-sensitive supervised policy when every action loss is defined, or a contextual bandit only with genuine chosen-action feedback;
   - PPO only in a simulator where actions change attack progress, service availability, or later observations.
4. Fallback: deterministic policy if models or policy artifacts are unavailable/mismatched.

When threat evidence is unavailable, the policy receives an explicit `EVIDENCE_UNAVAILABLE` state. The degraded policy never invents a low threat score: management/control traffic follows its safety rule; configured low-impact traffic may be rate-limited/allowed with audit; high-impact cross-zone access is denied or rate-limited according to the accepted deterministic table. Exact behavior is frozen with the seeded policy fixtures before P1 acceptance.

### Enforcement placement

The primary enforcement point is the OVS core/zone boundary:

- `ALLOW`: no BlockFire deny/meter/redirect rule; existing BlockFire rule may be explicitly revoked.
- `BLOCK`: higher-priority OpenFlow drop rule.
- `RATE_LIMIT`: OpenFlow 1.3 meter, verified on the selected OVS version.
- `QUARANTINE`: redirect or VLAN-tag to an isolated quarantine port/segment; disabled until its connectivity contract passes.

All rules use a BlockFire cookie namespace, TTL, idempotency key, and rollback record. `NullEnforcer` is used outside the lab.

Reference namespace proposal to validate in P0:

- bridge: `sw-core`;
- tables: safety `0`, mitigation `10`, baseline `20`;
- priorities: safety `40000–40999`, mitigation `30000–39999`, baseline miss `0`;
- cookie: `0xB10CF10000000000/0xFFFFFFFF00000000`, lower 32 bits are the action ID;
- meter/group ID prefix: `0xBF000000`;
- mirror/ports: `bf-monitor`, `bfmon0`, `bfquar0`.

Table 0 explicitly preserves manifest-listed management and required ARP/control traffic. Miss goes to table 10; table 10 miss goes to table 20; table 20 owns ordinary forwarding. The reference demo fails open to baseline forwarding if dynamic control is absent, while cross-zone baseline policy is separately configured and audited.

### Capture placement

The P2 lab installs one cookie-owned OpenFlow-13 IPv4 clone flow in table 10 that outputs each selected packet to `bfmon0` before continuing to table 20. This is the documented OVS capture alternative to a SPAN mirror: its OpenFlow monitor-port counter, raw monitor-interface receive counter, and all-Ethernet libpcap record count describe the same envelope. The evidence bundle then derives an IPv4-only PCAP for the frozen replay reader and records the explicit non-IPv4 exclusion count. Raw PCAP persistence is independent of the scoring queue so scoring overload does not automatically erase packet evidence, but capture is not assumed lossless. The pipeline records interface/kernel/libpcap drops, file-write failures, rotation state, and OVS-versus-capture count reconciliation. Any mismatch sets `capture_degraded`; the evidence bundle states whether capture is pre- or post-enforcement. Queue saturation has its own visible degraded state and counters.

### Audit architecture

- One serialized writer per node.
- RFC 8785 JCS canonical serialization with domain-separated SHA-256 event hashes.
- Monotonic sequence and previous-record hash detect local editing and order changes.
- The core release creates periodic chain checkpoints containing log ID, node ID, last sequence, final event hash, receiver-assigned timestamp, and prior checkpoint hash.
- A host-side checkpoint receiver holds the pure-Ed25519 signing key outside the Mininet VM, accepts only authenticated pre-enrolled node/log pairs on the host-only management interface, rate-limits submissions, rejects rollback/prior-head mismatches, assigns its own timestamp, signs accepted heads, and retains them with `fsync`.
- Verification checks schema, sequence, event chain, checkpoint chain, signature, and external head.
- Merkle batches/inclusion/consistency proofs are P7 work unless promoted through an ADR.
- The local chain does not prove that an event was never omitted before it reached the writer. The receiver attests accepted checkpoint ordering relative to its retained head, not the truth or completeness of submitted events.

### API boundary

- Read API and WebSocket bind to loopback by default.
- Control endpoints require a token and explicit `DEMO_MODE=true`.
- The tamper demonstration copies an evidence fixture to a disposable sandbox and never mutates the authoritative log.
- Long-running verification and scenario operations are jobs; request handlers do not block the event loop.

## Failure modes

| Failure | Required behavior |
|---|---|
| Model artifact/schema mismatch | Emit `EVIDENCE_UNAVAILABLE`; use the versioned degraded deterministic policy |
| Scoring queue saturation | Mark degraded and count loss; continue capture best-effort while recording capture drops/write failures |
| Enforcer failure | Record failed result; do not report action as applied |
| API/dashboard failure | Pipeline and audit continue |
| Audit partial final line | Quarantine partial line, verify through last committed checkpoint |
| Process shutdown | Stop scenarios, drain within bound, revoke owned rules, checkpoint log |
| Learned-policy uncertainty | Use deterministic safe fallback |

## Deployment units

- `blockfire-core`: capture, features, evidence, policy, audit
- `blockfire-api`: local read/control interface
- `blockfire-ui`: dashboard
- `SQLiteQueryStore` for the core single-node query projection, behind a repository interface; PostgreSQL is an optional scale adapter
- Mininet/OVS: privileged isolated lab runtime

The first implementation may run core and API in one process. Distribution is not required to prove the architecture.
