# Risk Register

| ID | Risk | Trigger | Mitigation | Residual risk | Owner capability |
|---|---|---|---|---|---|
| RK-001 | Wrong/outdated SIH problem provenance | No official current statement | P0-W01/B-001 gate; conservative branding | Organizer rules may change | Governance |
| RK-002 | Mininet traffic escapes lab | Route/preflight failure | Closed VM network, egress deny, kill switch | Shared host/process exposure | Network |
| RK-003 | OVS rules disrupt management | Management probe fails | Safety table, out-of-band path, owned cookies | Operator error | Enforcement |
| RK-004 | OpenFlow control path incompatible | Barrier/meter/cleanup test fails | Direct-OVS smoke; controller promotion only if required | Runtime drift | Network |
| RK-005 | Feature semantics differ across datasets | Mapping marked approximate/unavailable | Separate benchmarks or same-extractor PCAP | Domain shift remains | Data |
| RK-006 | Overlapping-window leakage | Shared capture ID across splits | Pre-window grouped split audit | Hidden duplicated content | Data |
| RK-007 | Labels contaminate benign traffic | Ambiguous overlap | Full event key and ambiguous label | Imperfect generator timestamps | Data |
| RK-008 | High benchmark metric fails live domain | Cross-domain drop | Report separately; prioritize own captures | Limited scenario diversity | ML |
| RK-009 | Anomaly system overclaims zero-day | Marketing text says zero-day | Claims ledger and OOD wording | Judges may expect stronger term | Claims |
| RK-010 | PPO is scientifically invalid | Actions do not alter next state | Contextual baseline; transition gate | Simulator may still be approximate | Policy |
| RK-011 | Reward produces block-everything | Benign disruption/action skew | Outcome costs and tuned baselines | Cost weights subjective | Policy |
| RK-012 | QUARANTINE cannot recover | Management/remediation unreachable | Optional until isolated recovery test | OVS version differences | Enforcement |
| RK-013 | Queue overload hides attacks | Drops/degraded state | Raw capture, counters, load tests, fallback | Delayed response | Runtime |
| RK-014 | Audit chain fully rewritten/truncated | Head mismatch or missing anchor | Signed external heads and states | Pre-writer omission | Audit |
| RK-015 | Fabric consumes critical-path effort | Core work blocked by network setup | P7 only, asynchronous adapter | Reduced blockchain demo | Governance |
| RK-016 | IPFS leaks or loses evidence | Public CID/provider or unpinned data | Encrypt, pin, synthetic data, defer | Metadata exposure | Audit |
| RK-017 | Control API becomes attack launcher | Arbitrary target/command accepted | Allowlist IDs, auth, loopback, caps | Local credential theft | API |
| RK-018 | Demo metrics differ from reports | Version/hash mismatch | Artifact manifests and T-REL-002 | Manual slide error | Evidence |
| RK-019 | Contributor count changes | Assignment unavailable | Dynamic capability lanes | Knowledge concentration | Governance |
| RK-020 | Scope expands without closure | Optional work blocks core gate | P7 isolation and change control | Judge-requested change | Product |

Risks are reviewed at every phase gate and whenever a trigger fires.
