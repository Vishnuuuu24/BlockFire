# Compact Project Memory

This file accelerates handoff. It is not authoritative over requirements, ADRs, status, or evidence.

## Mission

Build a safe, reproducible BlockFire vertical slice: traffic → flow evidence → threat/context evidence → policy → OVS enforcement → tamper-evident audit → API/dashboard.

## Current state

- Planning and contract review only; no implementation evidence.
- Active phase: P0.
- Public repository was empty at the initial audit.
- Official SIH 2026 provenance for SIH25160 remains unverified; public evidence associates the ID with SIH 2025.

## Frozen-direction proposals

- Minimal role-complete Mininet topology; 12 protected + 3 external hosts is the optional scale profile.
- Linux VM authoritative for Mininet/OVS; replay portable.
- One-second emissions over five-second rolling flow evidence.
- 30 persisted numeric features plus typed categorical metadata; model vectors declare their dimensions.
- Capture/scenario grouped splits before windows.
- Known classification and unseen-family/OOD evidence are separate.
- Resource criticality is not trust.
- Deterministic cost matrix first; cost-sensitive supervision when all action losses exist, contextual bandit only with bandit feedback, and PPO only with action-dependent transitions.
- OVS/OpenFlow core PEP with owned cookies, barriers, TTL, rollback.
- Signed external sequential-chain checkpoints; Merkle/Fabric/IPFS optional.
- Control API is authenticated, allowlisted, loopback/demo-mode only.

## Resume

Read `PROJECT_STATUS.md`, then the active phase file and `ledgers/WORK_LEDGER.md`. Do not infer progress from this memory.
