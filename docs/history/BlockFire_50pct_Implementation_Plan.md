> **LEGACY INPUT — NOT AUTHORITATIVE.** This preserved proposal predates the corrected BlockFire control suite. Its internal ADR-001 through ADR-007 labels are `LEGACY-ADR-001` through `LEGACY-ADR-007` and must not be confused with the current ADRs under `docs/ADR/`. Do not use this file for status, execution, or claims.

# BlockFire — AI-Driven Next-Generation Firewall
## Detailed Actionable Plan to 50% Project Completion

**Problem Statement ID:** SIH25160
**Title:** AI-Driven Next-Generation Firewall for Dynamic Threat Detection and Zero Trust Implementation
**Theme:** Blockchain & Cybersecurity | **Category:** Software
**Team ID:** 42 | **Team:** Hacksters

---

## 0. How This Document Works

This plan is written to be executed, not read. Every section contains:
- **What** to build (exact module, file, function)
- **How** it is judged done (acceptance criteria — binary pass/fail)
- **Who** owns it (role tags R1–R6)
- **When** it lands (day/week)

Nothing is marked complete on "code written." It is complete when its acceptance test passes and the artifact is committed with a demo-able output.

---

## 1. Defining "50% Complete" — The Contract

A common failure mode in SIH projects is building six components to 60% each and having zero working demos. We invert that: **50% completion = one complete, working vertical slice of the entire pipeline**, with the horizontally-scaled and cross-organizational features deferred.

### 1.1 What EXISTS at the 50% mark

| # | Capability | State at 50% |
|---|---|---|
| 1 | Mininet enterprise topology | Working, 3 subnets, 12 hosts, reproducible via one script |
| 2 | Attack simulation suite | 5 attack families scripted, labelled ground truth emitted |
| 3 | Packet capture + flow feature extraction | Live + offline (pcap) modes, 30-feature vector, <1s window |
| 4 | AI threat detection engine | Supervised model (known attacks) + autoencoder (zero-day), returns `threat_score ∈ [0,1]` |
| 5 | Zero Trust Context Engine | Rule + scoring based, returns `trust_score ∈ [0,1]` with 5 signal groups |
| 6 | RL Policy Engine (PPO) | Custom Gymnasium env, trained offline on replayed traffic, checkpointed agent, beats static-rule and random baselines |
| 7 | Enforcement layer | ALLOW / BLOCK / RATE_LIMIT / QUARANTINE actually applied via iptables/OVS in Mininet |
| 8 | Hash-chained tamper-evident local log | SHA-256 chain, per-node, verifier CLI, tamper demo works |
| 9 | Backend API | FastAPI + PostgreSQL, 12 endpoints, WebSocket live feed |
| 10 | Dashboard | React, 4 live panels — traffic, decisions, scores, log integrity |
| 11 | Evaluation harness | Precision/recall/F1/FPR + RL reward curves, reproducible report |
| 12 | Documentation | README, architecture doc, API spec, setup guide |

### 1.2 What is DEFERRED to the second half (50%→100%)

Being explicit about this prevents scope-creep panic in week 4.

| Deferred item | Why safe to defer | Second-half week |
|---|---|---|
| Hyperledger Fabric multi-org network + chaincode | Local hash-chain already gives tamper-evidence; Fabric adds *cross-org* trust only | W7–W9 |
| IPFS off-chain storage | Only needed once evidence blobs get large | W9 |
| Federated / collaborative threat-intel sharing | Requires Fabric first | W9–W10 |
| Online / continual RL retraining loop | Offline-trained agent is enough to prove the concept | W7–W8 |
| MFA-challenge + honeypot redirect actions | Extra action-space arms; add after 4-action agent is stable | W8 |
| Multi-node distributed deployment | Single-node proves logic | W10 |
| Hardened UI, auth, RBAC, deployment/Docker prod | Polish phase | W10–W11 |
| Adversarial-ML robustness testing | Needs stable model first | W10 |

### 1.3 The one-sentence 50% demo

> "We start Mininet, launch a mixed benign + attack traffic scenario, and the dashboard shows live flows being scored, the PPO agent choosing actions, iptables rules appearing on the target host, and the audit log verifying green — then we edit one log line by hand and the verifier goes red."

If you can do that on camera, you are at 50%.

---

## 2. Architecture Decisions (Lock These Now)

These are the decisions that cost a week each if revisited later. Decide in Day 1–2, write them into `docs/ADR/`, and do not reopen without a team vote.

### ADR-001 — Separation of scoring and decision
The AI detector answers **"how malicious is this?"** (`threat_score`). The Zero Trust engine answers **"how much do we trust this actor/context?"** (`trust_score`). Neither one decides. Only the RL agent decides the action. This keeps the reward signal clean and makes ablation studies possible later.

### ADR-002 — Flow-level, not packet-level
Decisions are made per bidirectional **flow** aggregated over a sliding window (default 5s, stride 1s), not per packet. Packet-level is computationally infeasible in the demo and gives the RL agent an unusably noisy observation.

### ADR-003 — Offline-first RL
The PPO agent trains against a **replay environment** built from recorded, labelled traffic, not against live Mininet. Live Mininet is 100–1000× slower per step and would make training take days. Live mode is inference-only at 50%.

### ADR-004 — Hash chain now, blockchain later
Every node keeps a local append-only `SHA-256` hash chain. Periodically (every N records) a **Merkle root** is computed. Fabric later anchors only those roots. This means the Fabric integration is an *addition*, not a *rewrite*.

### ADR-005 — Enforcement abstraction
All enforcement goes through an `Enforcer` interface with two implementations: `IptablesEnforcer` (Mininet host namespace) and `NullEnforcer` (dry-run for training/CI). Never call `iptables` directly from business logic.

### ADR-006 — Single source of truth for schemas
All inter-module data (`FlowFeatures`, `ThreatVerdict`, `TrustVerdict`, `PolicyDecision`, `AuditRecord`) are **Pydantic models** in `blockfire/schemas/`. No dicts crossing module boundaries.

### ADR-007 — Stack freeze
Python 3.11, PyTorch 2.x, Stable-Baselines3 2.x, Gymnasium (not legacy `gym`), FastAPI, PostgreSQL 16, React 18 + Vite, Mininet 2.3.x on Ubuntu 22.04. No version drift; `requirements.txt` pinned.

---

## 3. System Architecture (Target State at 50%)

```
┌──────────────────────────────────────────────────────────────────────┐
│                      MININET SIMULATED ENTERPRISE                    │
│   DMZ (web,dns)   │   CORP (hosts,db)   │   OPS (scada,iot)          │
│   attacker hosts: DDoS, PortScan, BruteForce, Exfil, Malware-C2      │
└───────────────────────────┬──────────────────────────────────────────┘
                            │ mirrored traffic (tcpdump / OVS span)
                            ▼
              ┌──────────────────────────────┐
              │  1. CAPTURE & FEATURE EXTRACT │  Scapy / CICFlowMeter / Zeek
              │  → FlowFeatures (30 dims)     │
              └───────────────┬──────────────┘
                              │
        ┌─────────────────────┴─────────────────────┐
        ▼                                           ▼
┌──────────────────────┐                 ┌────────────────────────┐
│ 2. AI THREAT DETECT  │                 │ 3. ZERO TRUST ENGINE   │
│ XGBoost (known)      │                 │ identity/device/asset/ │
│ + Autoencoder (0-day)│                 │ behavior/network       │
│ → threat_score, class│                 │ → trust_score, reasons │
└──────────┬───────────┘                 └───────────┬────────────┘
           └────────────────┬──────────────────────-─┘
                            ▼
              ┌──────────────────────────────┐
              │ 4. RL POLICY ENGINE (PPO)    │  obs(24) → action(4)
              │ Stable-Baselines3            │
              └───────────────┬──────────────┘
                              ▼
              ┌──────────────────────────────┐
              │ 5. ENFORCEMENT               │  iptables / OVS flows
              │ ALLOW BLOCK RATELIMIT QUAR   │
              └───────────────┬──────────────┘
                              ▼
              ┌──────────────────────────────┐
              │ 6. TAMPER-EVIDENT AUDIT LOG  │  SHA-256 chain + Merkle
              │    (Fabric anchor = phase 2) │
              └───────────────┬──────────────┘
                              ▼
        ┌─────────────────────────────────────────┐
        │ 7. FastAPI backend  ⟷  PostgreSQL       │
        │ 8. React dashboard (WebSocket live)     │
        └─────────────────────────────────────────┘
```

---

## 4. Repository Structure (Create on Day 1)

```
blockfire/
├── README.md
├── requirements.txt
├── docker-compose.yml              # postgres + backend + frontend
├── Makefile                        # make sim / train / serve / verify / test
├── docs/
│   ├── ARCHITECTURE.md
│   ├── SETUP.md
│   ├── API.md
│   └── ADR/ADR-001..007.md
├── blockfire/
│   ├── __init__.py
│   ├── schemas/                    # ADR-006 — Pydantic contracts
│   │   ├── flow.py                 # FlowFeatures
│   │   ├── verdict.py              # ThreatVerdict, TrustVerdict
│   │   ├── decision.py             # PolicyDecision, Action enum
│   │   └── audit.py                # AuditRecord
│   ├── sim/                        # Mininet
│   │   ├── topology.py
│   │   ├── traffic_benign.py
│   │   └── attacks/
│   │       ├── ddos.py  portscan.py  bruteforce.py  exfil.py  c2beacon.py
│   ├── capture/
│   │   ├── sniffer.py              # live capture
│   │   ├── pcap_reader.py          # offline
│   │   ├── flow_assembler.py       # packets → flows (5-tuple, window)
│   │   └── features.py             # flow → 30-dim vector
│   ├── detection/
│   │   ├── train_supervised.py
│   │   ├── train_autoencoder.py
│   │   ├── engine.py               # ThreatEngine.score(FlowFeatures)
│   │   └── models/                 # .pkl / .pt checkpoints
│   ├── zerotrust/
│   │   ├── identity.py  device.py  asset.py  behavior.py  network.py
│   │   └── engine.py               # TrustEngine.evaluate(ctx)
│   ├── rl/
│   │   ├── env.py                  # FirewallEnv(gymnasium.Env)
│   │   ├── reward.py
│   │   ├── train_ppo.py
│   │   ├── baselines.py            # StaticRule, Random, AlwaysAllow agents
│   │   └── checkpoints/
│   ├── enforce/
│   │   ├── base.py                 # Enforcer ABC
│   │   ├── iptables.py
│   │   └── null.py
│   ├── audit/
│   │   ├── chain.py                # append, hash, merkle_root
│   │   ├── verifier.py             # CLI: blockfire-verify <logfile>
│   │   └── anchor_stub.py          # interface Fabric will implement later
│   ├── api/
│   │   ├── main.py                 # FastAPI app
│   │   ├── routes/                 # flows, decisions, audit, metrics, control
│   │   ├── db/                     # SQLAlchemy models + migrations
│   │   └── ws.py                   # WebSocket live feed
│   └── pipeline/
│       └── orchestrator.py         # wires 1→6 together, live + replay modes
├── frontend/                       # React + Vite
│   └── src/pages/{Live,Decisions,Models,Audit}.jsx
├── data/
│   ├── raw/                        # CICIDS2017 etc (gitignored)
│   ├── processed/                  # feature parquet
│   └── captures/                   # our own labelled pcaps
├── eval/
│   ├── evaluate_detection.py
│   ├── evaluate_policy.py
│   └── reports/
└── tests/
    ├── unit/  integration/  e2e/
```

---

## 5. Team Allocation (6 Members)

| Role | Owner | Primary modules | Secondary |
|---|---|---|---|
| **R1 — Network/Sim Lead** | | `sim/`, `capture/`, `enforce/` | Demo scripting |
| **R2 — ML Detection Lead** | | `detection/`, datasets, `eval/evaluate_detection.py` | Feature engineering |
| **R3 — RL Lead** | | `rl/`, reward design, `eval/evaluate_policy.py` | Baselines |
| **R4 — Zero Trust + Security Lead** | | `zerotrust/`, `audit/`, threat model | Fabric prep (phase 2) |
| **R5 — Backend Lead** | | `api/`, DB schema, `pipeline/orchestrator.py` | Docker, CI |
| **R6 — Frontend + Docs Lead** | | `frontend/`, `docs/`, PPT, demo video | Test writing |

**Pairing rule:** R2↔R3 share the feature vector contract; R1↔R5 share the capture→API contract; R4↔R5 share the audit→DB contract. Any contract change requires both owners to approve the PR.

---

## 6. Week-by-Week Execution Plan

Assumes a **6-week runway to the 50% milestone** with ~15 focused hours/week/person. Compress or stretch by scaling week boundaries; keep the ordering.

---

### WEEK 0 (Days 1–3) — Foundation & Freeze

**Goal:** Nobody is blocked on setup after Day 3.

| Day | Task | Owner | Acceptance criteria |
|---|---|---|---|
| 1 | Repo init, structure scaffolded, `.gitignore`, branch protection on `main` | R5 | `git clone && make setup` works on a fresh Ubuntu 22.04 VM |
| 1 | Pin `requirements.txt`, create Python 3.11 venv, Dockerfile for postgres | R5 | `docker compose up` brings up Postgres 16 |
| 1 | Write ADR-001 … ADR-007 into `docs/ADR/` | All (30-min meeting) | All 6 members have signed off in the PR |
| 2 | Define **all** Pydantic schemas in `blockfire/schemas/` | R5 + R2 + R3 | `pytest tests/unit/test_schemas.py` green; schemas frozen |
| 2 | Install Mininet, verify `sudo mn --test pingall` | R1 | Passes |
| 2 | Download CIC-IDS2017 + UNSW-NB15 to `data/raw/`, checksum | R2 | Files present, row counts logged |
| 3 | CI: GitHub Actions running `ruff` + `pytest` on PR | R5 | Red CI blocks merge |
| 3 | Kanban board (GitHub Projects) with every task in this doc as an issue | R6 | ≥60 issues created, all labelled with owner + week |

**Week 0 exit gate:** Every member has run the repo locally and pushed one commit.

---

### WEEK 1 — Simulation, Capture, Feature Extraction

**Goal:** We can produce labelled flow-feature data from our own network, not just from a downloaded CSV.

#### 1.1 Mininet topology (`sim/topology.py`) — R1
Build a 3-zone enterprise:

| Zone | Hosts | Purpose |
|---|---|---|
| DMZ | `web1`, `web2`, `dns1` | Public-facing, criticality 0.7 |
| CORP | `wks1`–`wks4`, `db1`, `fileserv` | Internal, criticality 0.9 for `db1` |
| OPS | `scada1`, `iot1`, `iot2` | Critical infra, criticality 1.0 |
| EXT | `att1`, `att2`, `ext1` | Attackers + benign external |

- Switches: `s_dmz`, `s_corp`, `s_ops`, core `s_core` (OVS).
- Link params: 100Mbps, 2ms delay, 0.01% loss (realism for flow stats).
- Every host gets a static IP in a documented plan (`docs/IPPLAN.md`).
- **Acceptance:** `sudo python -m blockfire.sim.topology` → pingall 100%, topology diagram auto-generated to `docs/topology.png`.

#### 1.2 Benign traffic generator (`sim/traffic_benign.py`) — R1
- HTTP browsing (`curl` loops with Poisson inter-arrival), DNS queries, SSH sessions, SMB-like file transfers, periodic DB queries.
- Must produce **diurnal-ish variation** (busy/idle phases) so the behavioral baseline has something to learn.
- **Acceptance:** 10-minute run produces ≥5,000 flows across ≥6 distinct services.

#### 1.3 Attack suite (`sim/attacks/`) — R1 (+R4 review)
Five families, each emitting a **ground-truth label file** (`attack_id, src, dst, start_ts, end_ts, family`):

| Script | Technique | Tooling | MITRE ATT&CK |
|---|---|---|---|
| `ddos.py` | SYN flood / HTTP flood | hping3 / Scapy | T1498 |
| `portscan.py` | SYN + stealth scan | nmap | T1046 |
| `bruteforce.py` | SSH/FTP credential stuffing | hydra / custom | T1110 |
| `exfil.py` | Large slow outbound transfer, DNS tunnelling | Scapy | T1048, T1071.004 |
| `c2beacon.py` | Periodic low-volume beacon with jitter | Scapy | T1071 |

- **Acceptance:** each script runs standalone against the topology, produces the label file, and its traffic is visible in a capture.

#### 1.4 Flow assembler + feature extraction (`capture/`) — R1 + R2
- 5-tuple keyed flows `(src_ip, src_port, dst_ip, dst_port, proto)`, bidirectional, 5s window / 1s stride, 60s idle timeout.
- **The 30-feature vector (freeze this list — R2 owns it):**

| # | Feature | # | Feature |
|---|---|---|---|
| 1 | flow_duration | 16 | fwd_iat_mean |
| 2 | total_fwd_packets | 17 | fwd_iat_std |
| 3 | total_bwd_packets | 18 | bwd_iat_mean |
| 4 | total_fwd_bytes | 19 | bwd_iat_std |
| 5 | total_bwd_bytes | 20 | syn_flag_count |
| 6 | fwd_pkt_len_mean | 21 | fin_flag_count |
| 7 | fwd_pkt_len_std | 22 | rst_flag_count |
| 8 | fwd_pkt_len_max | 23 | psh_flag_count |
| 9 | fwd_pkt_len_min | 24 | ack_flag_count |
| 10 | bwd_pkt_len_mean | 25 | urg_flag_count |
| 11 | bwd_pkt_len_std | 26 | down_up_ratio |
| 12 | flow_bytes_per_sec | 27 | avg_pkt_size |
| 13 | flow_pkts_per_sec | 28 | init_win_bytes_fwd |
| 14 | flow_iat_mean | 29 | active_mean |
| 15 | flow_iat_std | 30 | idle_mean |

- Protocol one-hot (TCP/UDP/ICMP) appended separately as 3 dims; port bucketing (well-known/registered/ephemeral) as 3 dims.
- Labeller joins flows against the attack ground-truth file by (src, dst, time overlap).
- **Acceptance:**
  - `pcap_reader.py` on a 5-min mixed capture → parquet with ≥30 columns + `label`.
  - Feature distributions for benign vs each attack family visibly separate on at least 5 features (plot committed to `eval/reports/`).
  - Extraction throughput ≥2,000 flows/sec offline.

#### 1.5 Week 1 deliverables
- `data/captures/scenario_01.pcap` + `data/processed/scenario_01.parquet` (labelled)
- `docs/topology.png`, `docs/IPPLAN.md`
- Unit tests: flow assembly correctness, feature math against hand-computed sample

**Week 1 exit gate:** One command produces labelled flow features from our own simulated attack.

---

### WEEK 2 — AI Threat Detection Engine

**Goal:** A callable engine that turns a `FlowFeatures` into a `ThreatVerdict` with a calibrated score.

#### 2.1 Data preparation — R2
- Combine: CIC-IDS2017 (primary, mapped to our 30 features), UNSW-NB15 (secondary, generalization check), our own Mininet captures (domain data).
- Handle class imbalance: stratified split 70/15/15, then SMOTE **or** class weights (pick one, document).
- Fit `StandardScaler` on train only; persist scaler alongside model. **A mismatched scaler is the #1 silent bug — write a test for it.**
- **Acceptance:** `data/processed/train|val|test.parquet` with documented class distribution.

#### 2.2 Supervised model — known attacks — R2
- Baseline: `RandomForest` → then `XGBoost` (tabular data; do **not** start with a deep net).
- Multi-class output: `{benign, ddos, portscan, bruteforce, exfil, c2}`.
- Calibrate probabilities (`CalibratedClassifierCV`, isotonic) — the RL agent needs a *meaningful* probability, not just an argmax.
- **Acceptance targets (test set):**
  - Macro-F1 ≥ 0.92 on CIC-IDS2017
  - FPR (benign misclassified as attack) ≤ 2%
  - Inference latency ≤ 3ms per flow (batch of 1)
  - Feature importance plot committed

#### 2.3 Anomaly model — zero-day path — R2
- Autoencoder (PyTorch): `30 → 20 → 10 → 4 → 10 → 20 → 30`, trained **only on benign traffic**.
- Reconstruction error → percentile-mapped anomaly score.
- Threshold set at 99th percentile of benign validation error.
- **Zero-day evaluation protocol (this is the money shot for judges):** hold out one entire attack family from training, verify the autoencoder still flags it.
- **Acceptance:** held-out-family detection recall ≥ 0.75 at ≤5% FPR. Repeat for all 5 families, report a table.

#### 2.4 Fusion into `ThreatEngine` (`detection/engine.py`) — R2
```
threat_score = w_s * P(attack | supervised) + w_a * normalized_anomaly_score
default: w_s = 0.6, w_a = 0.4   (tunable, logged in config)
```
Return `ThreatVerdict(threat_score, predicted_class, confidence, anomaly_score, model_versions)`.
- **Acceptance:** `ThreatEngine.score()` unit-tested with golden inputs; version string embedded in every verdict (needed for the audit log).

#### 2.5 Week 2 deliverables
- `detection/models/supervised_v1.pkl`, `autoencoder_v1.pt`, `scaler_v1.pkl`
- `eval/reports/detection_report_v1.md` — confusion matrices, ROC, PR curves, per-family table, zero-day table
- **Week 2 exit gate:** `ThreatEngine` scores a live-captured flow in under 5ms with a documented accuracy number.

---

### WEEK 3 — Zero Trust Context Engine + Audit Chain

Two independent workstreams run in parallel this week (R4 leads both, R5 assists on persistence).

#### 3.1 Zero Trust Context Engine (`zerotrust/`) — R4

Five signal groups, each returning a sub-score in `[0,1]`, combined into `trust_score`.

| Group | Module | Signals evaluated | Weight |
|---|---|---|---|
| **Identity** | `identity.py` | Known user? role? auth age? failed-auth count in window? privilege level vs. resource | 0.25 |
| **Device** | `device.py` | Registered MAC/host? OS posture flag? patch-level flag? first-seen recency | 0.20 |
| **Asset criticality** | `asset.py` | Destination host's criticality tier (DMZ 0.7 / CORP 0.9 / OPS 1.0), service sensitivity | 0.20 |
| **Behavior** | `behavior.py` | Deviation from per-host rolling baseline (bytes, connection count, distinct dst ports, time-of-day) via z-score | 0.25 |
| **Network** | `network.py` | Source zone, is cross-zone traversal? geo/reputation flag (static IOC list at 50%) | 0.10 |

```
trust_score = Σ (weight_i × subscore_i)     # higher = more trustworthy
```

**Implementation notes:**
- Backing store: `identity_registry.yaml`, `device_registry.yaml`, `asset_registry.yaml` in `config/` — seeded to match the Mininet topology. Real IAM integration is out of scope.
- Behavioral baseline: EWMA per (src_ip, service) over a warm-up period; store in Postgres table `behavior_baseline`.
- **"Never trust, always verify" must be visible:** the engine re-evaluates on *every* flow window, never caches a verdict past its TTL (default 30s). Log the re-evaluation count — judges ask about this.
- Every verdict carries a `reasons: list[str]` explaining which signals dragged the score down. This drives the dashboard's explainability panel.

**Acceptance:**
- Unit tests for each of the 5 sub-scorers with fixture contexts
- Scenario test: same flow from a registered CORP workstation vs. an unregistered EXT host → trust_score differs by ≥0.4
- Latency ≤ 5ms per evaluation
- 100% of verdicts contain at least one reason string

#### 3.2 Tamper-evident audit log (`audit/`) — R4 + R5

**Record schema (`AuditRecord`):**
```json
{
  "seq": 1042,
  "timestamp_utc": "2026-08-14T10:22:31.441Z",
  "node_id": "fw-node-01",
  "flow_id": "sha1(5-tuple+window_start)",
  "flow_summary": {"src":"10.0.2.5:44311","dst":"10.0.3.10:22","proto":"TCP","bytes":8241},
  "threat": {"score":0.91,"class":"bruteforce","model_version":"sup_v1+ae_v1"},
  "trust":  {"score":0.22,"reasons":["unregistered_device","cross_zone","auth_failures=17"]},
  "decision": {"action":"BLOCK","policy_version":"ppo_v3","agent_confidence":0.87},
  "enforcement": {"applied":true,"backend":"iptables","rule_id":"BF-1042","latency_ms":12},
  "prev_hash": "8f2c...e1",
  "record_hash": "a41b...9d"
}
```

**Chain rules (`chain.py`):**
- `record_hash = SHA256(canonical_json(record_without_hash) || prev_hash)`
- Genesis record has `prev_hash = "0"*64`
- Append-only JSONL file per node: `logs/fw-node-01.chain.jsonl`, opened `O_APPEND`
- Every **100 records** (configurable) compute a **Merkle root** over that batch, write a `CheckpointRecord`, and pass it to `anchor_stub.anchor(root, batch_range)` — which at 50% just writes to Postgres. **Fabric later replaces only this function.**

**Verifier (`verifier.py`), CLI `make verify`:**
- Recomputes the full chain, reports first divergence index
- Recomputes Merkle roots and compares against checkpoints
- Exit code 0 = intact, 1 = tampered (so CI can assert it)

**Acceptance:**
- `pytest tests/integration/test_chain_tamper.py` — writes 500 records, verifies OK, mutates byte in record #237, verifies FAIL at exactly index 237
- Merkle root recomputation matches for all batches
- Append throughput ≥ 5,000 records/sec
- Chain survives process kill mid-write (last partial line detected and reported, not crashed)

#### 3.3 Week 3 deliverables
- `config/*_registry.yaml`, `TrustEngine` with tests
- Working hash chain + verifier CLI + tamper test
- `docs/AUDIT_DESIGN.md` explaining hash-chain vs blockchain roles (this pre-answers the judges' "why blockchain?" question)

**Week 3 exit gate:** Given a flow, we can produce a `ThreatVerdict` **and** a `TrustVerdict` and append a verified audit record.

---

### WEEK 4 — Reinforcement Learning Policy Engine ⭐

This is the innovation core of the project. Budget the most time here.

#### 4.1 Environment spec (`rl/env.py`) — R3

**`FirewallEnv(gymnasium.Env)` — replay-based (ADR-003).**

**Observation space:** `Box(low=0, high=1, shape=(24,), dtype=float32)`

| Idx | Component | Source |
|---|---|---|
| 0 | threat_score | ThreatEngine |
| 1 | anomaly_score | ThreatEngine |
| 2–7 | predicted_class one-hot (6) | ThreatEngine |
| 8 | trust_score | TrustEngine |
| 9–13 | trust sub-scores (identity, device, asset, behavior, network) | TrustEngine |
| 14 | asset_criticality | AssetRegistry |
| 15 | normalized flow bytes (log-scaled) | FlowFeatures |
| 16 | normalized flow packets/sec | FlowFeatures |
| 17 | normalized flow duration | FlowFeatures |
| 18 | is_cross_zone (0/1) | NetworkContext |
| 19 | recent_block_rate (last 100 decisions on this src) | Env state |
| 20 | recent_alert_rate (system-wide, last 60s) | Env state |
| 21 | src_reputation (running penalty for this src) | Env state |
| 22 | current network load (normalized) | Env state |
| 23 | time-of-day (sin-encoded) | Env state |

**Action space:** `Discrete(4)` at 50%
`0 = ALLOW`, `1 = RATE_LIMIT`, `2 = QUARANTINE`, `3 = BLOCK`
(MFA_CHALLENGE and HONEYPOT_REDIRECT are added in the second half → `Discrete(6)`.)

**Reward function (`rl/reward.py`) — design carefully, this makes or breaks the project:**

| Situation | Reward |
|---|---|
| Attack flow, action = BLOCK | `+10 × asset_criticality` |
| Attack flow, action = QUARANTINE | `+7 × asset_criticality` |
| Attack flow, action = RATE_LIMIT | `+3 × asset_criticality` |
| Attack flow, action = ALLOW (**false negative**) | `−20 × asset_criticality` |
| Benign flow, action = ALLOW | `+5` |
| Benign flow, action = RATE_LIMIT | `−2` |
| Benign flow, action = QUARANTINE | `−6` |
| Benign flow, action = BLOCK (**false positive**) | `−12` |
| Any action, per-step | `−0.1 × action_severity` (severity: ALLOW 0, RATE 1, QUAR 2, BLOCK 3) — discourages trigger-happiness |
| Low-trust + high-threat correctly blocked | `+2` shaping bonus |
| High-trust + low-threat blocked | `−4` extra penalty |

Asymmetry is intentional: a false negative on a critical asset costs more than a false positive. Make the weights a config dict (`config/reward.yaml`) so you can run ablations and show a sensitivity table to judges.

**Episode design:** one episode = one replayed traffic scenario of 500–2,000 flow-windows, mixed benign + 1–3 attack families. Terminate on scenario end. Randomize scenario order and attack timing per episode.

#### 4.2 Baselines (`rl/baselines.py`) — R3
You **must** have these to prove the RL adds value:
1. `AlwaysAllowAgent` — floor
2. `RandomAgent` — floor
3. `StaticRuleAgent` — threshold policy: `BLOCK if threat_score > 0.8; RATE_LIMIT if > 0.5; else ALLOW` (this is "a normal firewall")
4. `OracleAgent` — uses ground-truth labels, gives the ceiling

**The headline result at 50% is: PPO beats StaticRule.** If it doesn't, the reward function or observation space is wrong — that's a debugging task, not a "keep training" task.

#### 4.3 PPO training (`rl/train_ppo.py`) — R3
- Stable-Baselines3 `PPO("MlpPolicy", ...)`
- Starting hyperparameters: `n_steps=2048`, `batch_size=64`, `n_epochs=10`, `gamma=0.99`, `gae_lambda=0.95`, `clip_range=0.2`, `ent_coef=0.01`, `lr=3e-4`, `net_arch=[128,128]`
- `VecNormalize` for observations; **save the normalizer with the model**
- Train ≥300k timesteps; TensorBoard logging on
- `EvalCallback` on a held-out scenario set; checkpoint best model
- Seed 3 runs (seeds 0,1,2) and report mean ± std — single-run numbers are not credible

**Acceptance criteria (Week 4 gate):**
| Metric | Target |
|---|---|
| Mean episode reward vs. StaticRule | ≥ +15% |
| Attack recall (block+quarantine on attack flows) | ≥ 0.90 |
| Benign false-block rate | ≤ 0.05 |
| Reward curve | monotonic-ish, converged (plateau visible in last 25% of training) |
| Inference latency | ≤ 2ms per decision |
| Reproducibility | fixed seed → identical result |

#### 4.4 Week 4 deliverables
- `rl/checkpoints/ppo_v1.zip` + `vecnormalize.pkl`
- `eval/reports/policy_report_v1.md` — reward curves, agent-vs-baseline table, action-distribution heatmap by (threat_score × trust_score) grid ← **this heatmap is the single best visual for the judges**
- Ablation: agent trained **without** trust_score inputs, to show Zero Trust contributes measurably

**Week 4 exit gate:** A trained agent, checkpointed, that provably beats a static firewall on the same traffic.

---

### WEEK 5 — Enforcement, Orchestration, Backend

**Goal:** The decisions stop being numbers in a notebook and start changing the network.

#### 5.1 Enforcement layer (`enforce/`) — R1
`Enforcer` ABC: `apply(decision) -> EnforcementResult`, `revoke(rule_id)`, `list_active()`, `flush()`.

`IptablesEnforcer` mapping:
| Action | Implementation |
|---|---|
| ALLOW | no-op (default policy), logged |
| BLOCK | `iptables -I FORWARD -s <src> -d <dst> -p <proto> --dport <port> -j DROP`, tagged with comment `BF-<seq>` |
| RATE_LIMIT | `iptables ... -m limit --limit 10/s --limit-burst 20 -j ACCEPT` + drop rule after |
| QUARANTINE | move host to isolated VLAN/namespace: drop all except management subnet |

- **TTL and revocation:** every rule gets a TTL (default 300s) and is auto-revoked by a background reaper. Otherwise the demo network deadlocks after 3 minutes.
- **Idempotency:** re-issuing an existing rule must not duplicate it.
- **Safety:** hard-coded allowlist for the management/control channel so you can never lock yourself out of your own demo. **Do this before your first live test, not after.**

**Acceptance:** integration test in Mininet — issue BLOCK between two hosts, `ping` fails; revoke, `ping` succeeds; rule count returns to baseline.

#### 5.2 Orchestrator (`pipeline/orchestrator.py`) — R5
The wire-up. Two modes:
- `--mode replay --pcap <file>` (deterministic, used for CI and eval)
- `--mode live` (Mininet, real-time)

Loop:
```
for flow_window in source:
    features  = extract(flow_window)
    threat    = threat_engine.score(features)
    trust     = trust_engine.evaluate(context_of(flow_window))
    obs       = build_observation(threat, trust, features, env_state)
    action    = policy.predict(obs, deterministic=True)
    result    = enforcer.apply(PolicyDecision(action, ...))
    record    = audit_chain.append(build_record(...))
    persist_and_broadcast(record)
```

- Fully async (`asyncio`), with a bounded queue between capture and scoring so a burst doesn't OOM.
- Backpressure policy: if queue full, drop-oldest and increment a `dropped_flows` metric (and surface it in the dashboard — honesty about limits impresses judges).
- **Acceptance:** end-to-end latency (packet seen → rule applied) ≤ 250ms p95 in live mode; ≥ 500 flow-windows/sec in replay mode.

#### 5.3 Backend API (`api/`) — R5

**PostgreSQL schema:**
| Table | Key columns |
|---|---|
| `flows` | flow_id, 5-tuple, window_start, feature JSONB |
| `threat_verdicts` | flow_id FK, score, class, anomaly, model_version |
| `trust_verdicts` | flow_id FK, score, subscores JSONB, reasons TEXT[] |
| `decisions` | flow_id FK, action, policy_version, confidence, latency_ms |
| `enforcements` | decision FK, rule_id, backend, applied, revoked_at |
| `audit_records` | seq, node_id, record_hash, prev_hash, payload JSONB |
| `checkpoints` | batch_start, batch_end, merkle_root, anchored_tx (NULL at 50%) |
| `behavior_baseline` | src_ip, service, ewma_bytes, ewma_conns, updated_at |
| `assets` / `devices` / `identities` | registry mirrors |

Index on `(window_start DESC)`, `(flow_id)`, `(seq)`.

**Endpoints (minimum 12):**
```
GET  /health
GET  /api/flows?limit&since&src&dst
GET  /api/flows/{flow_id}
GET  /api/decisions?action&since&limit
GET  /api/decisions/stats            → action distribution, FPR/FNR estimates
GET  /api/threat/model               → model versions, metrics
GET  /api/trust/{flow_id}            → subscores + reasons (explainability)
GET  /api/audit/records?from_seq&to_seq
GET  /api/audit/verify               → runs verifier, returns intact/tampered + index
GET  /api/audit/checkpoints
GET  /api/enforcement/active         → live rules with TTL remaining
POST /api/control/scenario/start     → kick off a sim scenario {name, duration}
POST /api/control/scenario/stop
WS   /ws/live                        → streams decisions as they happen
```

**Acceptance:** OpenAPI docs auto-generated at `/docs`; `pytest tests/integration/test_api.py` covers every endpoint; p95 response ≤ 100ms on 100k rows.

#### 5.4 Week 5 exit gate
Run `make demo-replay` → the full pipeline processes a recorded scenario, writes to Postgres, and `/api/audit/verify` returns intact.

---

### WEEK 6 — Dashboard, Evaluation, Hardening, Demo

#### 6.1 React dashboard (`frontend/`) — R6

Four pages, connected to the WebSocket:

**1. Live Operations**
- Real-time flow table (src → dst, service, threat bar, trust bar, action chip colour-coded)
- Throughput sparkline, decisions/sec, dropped_flows counter
- Attack-family timeline strip

**2. Decision Explorer**
- Filterable decision history
- Click a decision → drawer with: full feature vector, threat breakdown, **trust reasons list**, agent confidence, enforcement result, audit record hash
- This drawer *is* your explainability story. Build it well.

**3. Model & Policy**
- Detection metrics (from the eval report, served via API)
- Action-distribution heatmap over (threat × trust)
- PPO reward curve, agent-vs-baseline comparison bars

**4. Audit Integrity**
- Chain visualization (blocks with truncated hashes, linked)
- Big status badge: **CHAIN INTACT** / **TAMPER DETECTED @ seq N**
- Merkle checkpoint list, with an "Anchored to Fabric" column showing `pending` (honestly signalling phase 2)
- **A "Simulate Tamper" button** that corrupts a record in a sandbox copy and shows the verifier going red — this is your best 20 seconds of demo

**Acceptance:** dashboard runs against live backend, updates within 1s of a decision, no console errors, works at 1366×768 (projector resolution — check this before demo day).

#### 6.2 Evaluation harness (`eval/`) — R2 + R3
Reproducible, one-command:
```
make eval        # runs detection eval + policy eval, regenerates reports
```
Report contents:
- Detection: per-class precision/recall/F1, confusion matrix, ROC/PR, FPR, zero-day held-out family table
- Policy: mean±std reward over 3 seeds vs 4 baselines, recall/false-block, action distribution, ablation (no-trust-input)
- System: end-to-end latency histogram, throughput, resource usage
- Audit: append throughput, verification time on 100k records

#### 6.3 Hardening — All
- [ ] All modules have logging with correlation IDs (`flow_id` threaded through)
- [ ] Config centralized in `config/*.yaml`, no magic numbers in code
- [ ] Graceful shutdown: flush queues, revoke all enforcement rules, close chain cleanly
- [ ] Test coverage ≥ 60% on `blockfire/` (measure, don't guess)
- [ ] `make setup` verified on a **fresh** VM by someone who didn't write it
- [ ] `docs/SETUP.md` written by R6, executed by R1 to confirm it's accurate

#### 6.4 Demo package — R6
- 5-minute scripted demo with timing marks (below)
- Recorded backup video (**do not rely on live Mininet on demo day**)
- Updated SIH slides reflecting actual implemented state
- One-page architecture handout

---

## 7. The 50% Demo Script (Rehearse This)

| Time | Action | What the judge sees |
|---|---|---|
| 0:00–0:30 | `make sim-up` | Topology diagram, 12 hosts, pingall green |
| 0:30–1:00 | Start benign traffic | Dashboard fills with green ALLOW decisions, high trust scores |
| 1:00–1:45 | Launch `bruteforce.py` against `db1` | Threat score spikes, trust score collapses with visible reasons, action flips to BLOCK |
| 1:45–2:15 | `iptables -L` on target host | Real DROP rule with `BF-<seq>` comment exists |
| 2:15–2:45 | Launch a **held-out** attack family (zero-day story) | Supervised model says "unknown", autoencoder anomaly fires, agent still blocks |
| 2:45–3:15 | Open Decision Explorer drawer | Full explainability: features → threat → trust reasons → action → hash |
| 3:15–3:45 | Audit page, click Verify | CHAIN INTACT, 4,812 records, N Merkle checkpoints |
| 3:45–4:15 | Click "Simulate Tamper" | TAMPER DETECTED @ seq 2,391 — dramatic and unambiguous |
| 4:15–5:00 | Model & Policy page | PPO vs static-firewall bar chart, action heatmap, roadmap slide for Fabric/IPFS phase |

---

## 8. Master Task Checklist (Issue-Ready)

Copy each line into your tracker. `[W#]` = target week, `[R#]` = owner.

**Foundation**
- [ ] W0 R5 — Repo scaffold + Makefile + CI
- [ ] W0 R5 — Pin dependencies, Docker compose (Postgres)
- [ ] W0 All — Write & sign off ADR-001..007
- [ ] W0 R5/R2/R3 — Freeze Pydantic schemas
- [ ] W0 R1 — Mininet installed and verified
- [ ] W0 R2 — Datasets downloaded + checksummed
- [ ] W0 R6 — All issues created on board

**Simulation & Capture**
- [ ] W1 R1 — 3-zone topology with documented IP plan
- [ ] W1 R1 — Benign traffic generator (6+ services, diurnal)
- [ ] W1 R1 — ddos.py / portscan.py / bruteforce.py / exfil.py / c2beacon.py
- [ ] W1 R1 — Ground-truth label emitter per attack
- [ ] W1 R1 — Live sniffer + pcap reader
- [ ] W1 R1/R2 — Flow assembler (5-tuple, windowed)
- [ ] W1 R2 — 30-feature extractor + protocol/port encodings
- [ ] W1 R2 — Flow↔label joiner
- [ ] W1 R2 — Feature separability plots

**Detection**
- [ ] W2 R2 — Dataset merge + mapping to our feature schema
- [ ] W2 R2 — Split, scaler, imbalance handling (+ scaler-mismatch test)
- [ ] W2 R2 — RandomForest baseline
- [ ] W2 R2 — XGBoost model + probability calibration
- [ ] W2 R2 — Autoencoder trained on benign only
- [ ] W2 R2 — Held-out-family zero-day protocol (×5 families)
- [ ] W2 R2 — ThreatEngine fusion + versioning
- [ ] W2 R2 — detection_report_v1.md

**Zero Trust**
- [ ] W3 R4 — identity.py + identity_registry.yaml
- [ ] W3 R4 — device.py + device_registry.yaml
- [ ] W3 R4 — asset.py + criticality tiers
- [ ] W3 R4 — behavior.py + EWMA baseline in Postgres
- [ ] W3 R4 — network.py + static IOC list
- [ ] W3 R4 — TrustEngine weighted fusion + reasons
- [ ] W3 R4 — TTL-based continuous re-verification
- [ ] W3 R4 — Trust scenario tests

**Audit**
- [ ] W3 R4 — AuditRecord schema + canonical JSON
- [ ] W3 R4 — SHA-256 hash chain append
- [ ] W3 R4 — Merkle root per batch + CheckpointRecord
- [ ] W3 R4 — anchor_stub.py (Fabric-shaped interface)
- [ ] W3 R4 — Verifier CLI with exit codes
- [ ] W3 R4 — Tamper integration test (detects exact index)
- [ ] W3 R4 — docs/AUDIT_DESIGN.md ("why blockchain?" answer)

**Reinforcement Learning**
- [ ] W4 R3 — FirewallEnv with 24-dim observation
- [ ] W4 R3 — Reward function + config/reward.yaml
- [ ] W4 R3 — Scenario replay loader + randomization
- [ ] W4 R3 — 4 baseline agents incl. StaticRule + Oracle
- [ ] W4 R3 — PPO training script + TensorBoard + EvalCallback
- [ ] W4 R3 — 3-seed runs, mean±std reporting
- [ ] W4 R3 — Action-distribution heatmap
- [ ] W4 R3 — Ablation: no trust inputs
- [ ] W4 R3 — Checkpoint + VecNormalize persisted together
- [ ] W4 R3 — policy_report_v1.md

**Enforcement & Backend**
- [ ] W5 R1 — Enforcer ABC + NullEnforcer
- [ ] W5 R1 — IptablesEnforcer (4 actions)
- [ ] W5 R1 — Rule TTL + auto-revocation reaper
- [ ] W5 R1 — Management-channel allowlist (do first!)
- [ ] W5 R1 — Mininet enforcement integration test
- [ ] W5 R5 — Orchestrator (replay + live modes, async, backpressure)
- [ ] W5 R5 — Postgres schema + migrations + indexes
- [ ] W5 R5 — 12 REST endpoints + OpenAPI
- [ ] W5 R5 — WebSocket live feed
- [ ] W5 R5 — API integration tests

**Frontend, Eval, Ship**
- [ ] W6 R6 — Live Operations page
- [ ] W6 R6 — Decision Explorer + explainability drawer
- [ ] W6 R6 — Model & Policy page
- [ ] W6 R6 — Audit Integrity page + Simulate Tamper button
- [ ] W6 R2/R3 — `make eval` one-command report regeneration
- [ ] W6 All — Correlation-ID logging, config centralization, graceful shutdown
- [ ] W6 All — Coverage ≥60%
- [ ] W6 R6 — SETUP.md validated on fresh VM by a different person
- [ ] W6 R6 — Demo script rehearsed + backup video recorded
- [ ] W6 R6 — Slides updated to actual state

---

## 9. Risk Register (Live Document — Review Weekly)

| # | Risk | Likelihood | Impact | Mitigation | Trigger to act |
|---|---|---|---|---|---|
| R1 | RL reward hacking (agent blocks everything, farms attack reward) | **High** | High | Asymmetric FP penalty, action-severity cost, monitor action distribution every eval | Block rate >40% on benign-heavy scenario |
| R2 | PPO fails to beat StaticRule | Medium | **Critical** | Reward ablation sweep, check observation normalization, verify env determinism; fallback = DQN or contextual bandit | End of W4 gate fails |
| R3 | High false positives break usability | High | High | Probability calibration, trust score as damping input, tune threshold on val set | FPR >5% |
| R4 | Mininet instability / host resource limits | Medium | High | Cap topology size, run in dedicated VM with 8GB+, always have recorded pcaps as fallback | Any crash during a rehearsal |
| R5 | Feature schema churn breaks trained models | Medium | High | ADR-006 frozen schemas, model version embedded in every verdict, schema hash test in CI | Any PR touching `schemas/` |
| R6 | Training time exceeds available compute | Medium | Medium | Offline replay env (ADR-003), reduce timesteps, use Colab/Kaggle GPU for autoencoder | Training run >4h |
| R7 | Team member unavailable | Medium | Medium | Every module has a named secondary; no single-owner critical path | Any missed weekly standup |
| R8 | Demo-day live failure | Medium | **Critical** | Pre-recorded backup video + replay mode that needs no Mininet | Always assume this happens |
| R9 | Fabric integration underestimated for phase 2 | High | Medium | `anchor_stub.py` interface designed now; R4 spikes Fabric test-network in spare cycles from W5 | Phase 2 start |
| R10 | Dataset domain gap (CICIDS ≠ our Mininet traffic) | High | Medium | Fine-tune / retrain on our own captures; report both numbers honestly | Accuracy drops >15% on own data |
| R11 | Locking yourself out of the demo network via own firewall rule | Medium | High | Management allowlist hard-coded before first live test | — |

---

## 10. Weekly Cadence & Governance

- **Mon 30-min standup:** each person — done / doing / blocked. Blockers escalated same day.
- **Thu 45-min integration session:** everyone pulls `main`, runs `make test`, fixes what's broken. Non-negotiable.
- **Sun exit-gate review:** the week's acceptance criteria are demonstrated live by the owner, not described. Unmet criteria roll over with an explicit re-plan, never silently.
- **Definition of Done for any task:** code + unit test + docstring + updated docs + merged to `main` via PR with one reviewer + acceptance criteria demonstrated.
- **Branching:** `feat/<module>-<short>`, PRs to `main`, CI must be green, squash merge.

---

## 11. Metrics Dashboard — Track These Weekly

| Metric | W1 | W2 | W3 | W4 | W5 | W6 target |
|---|---|---|---|---|---|---|
| Flows extractable per second | ✓ | | | | | ≥2,000 |
| Detection macro-F1 | | ✓ | | | | ≥0.92 |
| Zero-day (held-out family) recall | | ✓ | | | | ≥0.75 |
| Trust engine latency | | | ✓ | | | ≤5ms |
| Chain tamper detection accuracy | | | ✓ | | | 100% |
| PPO reward vs StaticRule | | | | ✓ | | ≥+15% |
| Attack recall (policy) | | | | ✓ | | ≥0.90 |
| Benign false-block rate | | | | ✓ | | ≤0.05 |
| E2E latency p95 (live) | | | | | ✓ | ≤250ms |
| Test coverage | | | | | | ≥60% |

---

## 12. Notes on the Deck Itself (Fix Before Next Submission)

Small things that cost marks:
1. **Slide 3 lists "PFS" under Blockchain** — this should read **IPFS** (it's written correctly on slide 4). Fix the typo.
2. **The SIH logo on every slide says 2024** while the title says 2026. Swap in the current-year asset.
3. **Slide 1 header says "TITLE PAGE"** and **slide 2 says "IDEA TITLE"** — replace both with your actual project name, *BlockFire*. The template placeholders are still showing.
4. **Reference #3 duplicates its own title** ("Reinforcement Learning: Reinforcement Learning: An Introduction") and omits the authors — should be Sutton & Barto.
5. **Add a concrete metric or two** once Week 2 and Week 4 numbers exist. "Detects zero-day attacks" is a claim; "75% recall on held-out attack families at 5% FPR" is evidence, and evidence is what separates finalists.
6. **Consider making the hash-chain vs. Fabric split explicit on the slide** — judges frequently challenge "why blockchain at all?" Showing that you use a local hash chain for per-node speed and Fabric only for cross-org consensus demonstrates you chose it deliberately rather than for buzzword value.

---

## 13. Immediate Next 72 Hours

If you do nothing else this week, do this:

1. **Today:** Create the repo with the exact structure in §4. Commit an empty skeleton. Push.
2. **Today:** Hold the 30-minute ADR meeting. Write the 7 ADRs. Everyone signs.
3. **Tomorrow:** Freeze the Pydantic schemas (§4, ADR-006). This unblocks all six people to work in parallel.
4. **Tomorrow:** R1 gets Mininet pingall passing; R2 starts the CIC-IDS2017 download (it's large — start it early).
5. **Day 3:** CI green on an empty test suite. Board populated from §8. Assign R1–R6 names.

The single biggest predictor of finishing is whether the schema contract is frozen by Day 3. Everything else parallelizes off it.
