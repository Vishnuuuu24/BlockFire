# Technology Stack

## Selected baseline

| Layer | Selection | Reason |
|---|---|---|
| Language | Python 3.11 baseline, exact patch pinned after environment smoke | Compatible ecosystem; avoid claiming support before smoke test |
| Schemas/config | Pydantic 2 and YAML with strict validation | Typed contracts and readable configuration |
| Network lab | Mininet with Open vSwitch on Linux | Real kernel/network processes in an isolated reproducible emulation |
| OpenFlow control | Direct `ovs-ofctl` argument vectors for the bounded core | Smallest proactive control surface; no removed controller CLI dependency |
| Capture | `ovs-tcpdump`/SPAN plus tcpdump/Scapy parsing | Explicit mirrored boundary and PCAP evidence |
| Tabular ML | scikit-learn baseline; XGBoost only if justified by measured gain | Strong, auditable tabular baselines |
| Anomaly | scikit-learn one-class baseline, then PyTorch autoencoder if it wins | Prevent complexity from preceding evidence |
| Learned policy | deterministic cost matrix, then cost-sensitive supervision; contextual bandit only with chosen-action feedback; Stable-Baselines3 PPO only after the sequential-transition gate | Match algorithm to evidence and environment semantics |
| API | FastAPI | Typed OpenAPI and WebSocket support |
| Persistence | SQLite query projection behind a repository interface; signed JSONL chain for audit authority | Minimal single-node core with a clean PostgreSQL upgrade path |
| UI | React + Vite + TypeScript | Fast dashboard iteration with typed contracts |
| Testing | pytest, Ruff, mypy/pyright as selected, Playwright for UI | Layered reproducibility |
| Packaging | `pyproject.toml`, lockfile, Docker Compose for unprivileged services | Reproducible dependencies without pretending Mininet is ordinary app container |

## Version policy

- Major/minor families in this document are preferences, not pins.
- Exact versions are frozen only after the reference environment smoke test.
- The lockfile and environment manifest are the machine-readable authority.
- Model artifacts include library versions and reject incompatible schemas/transforms.

## Deliberately deferred

- OS-Ken/Ryu or another SDN controller unless a measured reactive-event requirement exceeds direct `ovs-ofctl`
- Kubernetes
- Kafka or distributed queues
- Microservice decomposition
- Fabric/IPFS before local evidence and anchoring contracts pass
- Deep neural detector before tree/linear baselines
- PostgreSQL until measured concurrency/scale or deployment requirements exceed the SQLite core

## Selection rule

A technology is added only if it satisfies a requirement more clearly than the existing stack and includes setup, test, failure, and rollback evidence.
