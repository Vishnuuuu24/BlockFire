# BlockFire Product Requirements Document

## Product statement

BlockFire is a hackathon-grade research prototype that observes network flows in an isolated enterprise emulation, produces explainable threat and access-context evidence, selects a bounded response, enforces it at an inline software-defined network boundary, and records a verifiable audit trail.

It demonstrates an architecture and evidence chain. It is not represented as a production-ready next-generation firewall.

## Problem

Static perimeter rules cannot by themselves demonstrate context-aware access control, unknown-behavior detection, or adaptive response. Security prototypes often stop at model accuracy and never prove that a decision changes network behavior or remains auditable. BlockFire closes that demonstration gap.

## Users

- Hackathon judges evaluating novelty, feasibility, impact, and technical depth
- Security/network operators exploring a decision
- Researchers/developers reproducing detector and policy experiments
- Project contributors integrating network, model, API, UI, and evidence components

## Core value proposition

For each flow decision, BlockFire can answer:

1. What traffic was observed?
2. What known-attack and anomaly evidence existed?
3. What subject, device, behavior, and network context was evaluated?
4. What was the asset impact?
5. Which policy chose the response and why?
6. Was the response applied and later revoked?
7. Can the decision record be verified against a trusted checkpoint?

## Originality position

Public non-organizer evidence indicates that SIH25160 already appeared in SIH 2025 and had prior competing/winning solutions. BlockFire therefore must not rely on the generic combination of “classifier + anomaly model + trust score + dashboard” as its novelty.

The proposed differentiation is:

- leakage-safe and domain-separated evaluation rather than inflated row-wise metrics;
- explicit known-versus-unseen claim boundaries;
- selected NIST SP 800-207 logical roles mapped to a policy engine, administrator, and OVS enforcement point;
- verified network effect rather than detection-only output;
- method-valid policy comparison rather than PPO by name;
- tamper evidence relative to separately host-retained signed checkpoints;
- complete requirement-to-evidence traceability visible in the demo.

The official/current organizer statement remains a P0 gate, so this originality position may be refined after B-001 closes.

## Demo-critical journey

1. Start the isolated Mininet topology and verify healthy baseline connectivity.
2. Start a reproducible benign-plus-attack scenario.
3. Observe one-second decision snapshots built from a five-second rolling context.
4. Show known-attack probability, anomaly evidence, access-context risk, asset impact, and policy reasons separately.
5. Apply a tagged OVS action and verify the expected connectivity/rate/isolation effect.
6. Stream the result to the dashboard and append the audit event.
7. Verify the chain and signed checkpoint.
8. Modify a disposable copy and show exact divergence without touching authoritative evidence.

## Product principles

- A visible, reproducible vertical slice outranks broad disconnected features.
- Deterministic safety policy precedes learned policy.
- Evidence outranks headline metrics.
- Zero Trust is a policy architecture, not a decorative score.
- Blockchain is used only where multi-party anchoring adds demonstrable value.
- The demo remains safe, local, and recoverable.

## In scope for the core release

- Reproducible Mininet/OVS enterprise lab
- Protected DMZ, CORP, and OPS zones plus external actors
- Versioned traffic scenarios and ground truth
- Offline replay and live capture paths using the same flow contract
- Known-attack classification and benign-trained anomaly evidence
- Continuous access-context evaluation
- Deterministic policy with bounded actions
- OVS-based ALLOW, BLOCK, and RATE_LIMIT; QUARANTINE after its acceptance test exists
- Tamper-evident audit log with separately host-retained signed checkpoints
- Local API, WebSocket feed, and demo dashboard
- Reproducible detection, policy, enforcement, system, and audit evaluation
- Optional learned policy only after its scientific gate passes

## Explicitly not claimed by the core release

- Production-grade firewall throughput or hardening
- Guaranteed detection of real zero-day attacks
- Complete identity-provider or endpoint-posture integration
- Cryptographic proof that events were never omitted before logging
- Immutability without an external trust anchor
- Real multi-organization consensus
- Safe deployment on arbitrary networks

## Optional innovation track

- Action-dependent PPO environment and policy
- Hyperledger Fabric anchoring between independent organizations
- IPFS evidence-blob storage
- Federated threat-intelligence exchange
- Human-in-the-loop feedback and continual learning
- Hardware or multi-node deployment

These items may strengthen the project but may not block the core demonstration.

## Success definition

The core release succeeds when a fresh reference environment can run a documented scenario and produce:

- verified network effect;
- explainable decision record;
- registered metrics from sealed test scenarios;
- intact audit verification and a safe tamper demonstration;
- a complete evidence bundle regenerable by command.
