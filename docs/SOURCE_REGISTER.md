# Source Register and External Verification

**Research/access date:** 2026-07-26

## Evidence policy

Official standards, upstream documentation, organizer material, and dataset-owner pages are authoritative only for their stated scope. Peer-reviewed work supports scientific method and limitations. Repository/issues evidence supports maintenance observations. Reddit and other practitioner posts are anecdotal stress tests only: they may reveal a failure mode but never establish a technical claim. A source can validate a planning decision; it cannot prove that BlockFire implements or passes it.

Status vocabulary:

- `CONFIRMED`: the linked source was opened or otherwise verified and supports the bounded use shown.
- `CORROBORATIVE`: useful independent evidence, but not the responsible authority.
- `ANECDOTAL`: opinion used only to challenge a plan.
- `PENDING`: the exact authoritative fact still requires evidence.

## Challenge, governance, and traceability

| ID | Source/version | Supports | Limitation | Status |
|---|---|---|---|---|
| SRC-GOV-001 | [Official SIH 2025 problem-statements page](https://www.sih.gov.in/sih2025PS) | B-001, P0-W01 | Public page is for 2025 and its currently rendered table does not establish SIH25160 or any 2026 assignment | CONFIRMED |
| SRC-GOV-002 | [PIB SIH 2025 release](https://www.pib.gov.in/PressReleasePage.aspx?PRID=2202893&lang=1&reg=1) | B-001 context | Event context only; not the problem statement | CONFIRMED |
| SRC-GOV-003 | [SIH College SPOC Guidelines 2024](https://sih.gov.in/letters/Guidelines-College-SPOC.pdf) | P0-W02, NFR-009 | 2024 criteria; must not be presented as 2026 rules | CONFIRMED |
| SRC-GOV-004 | [Independent SIH25160 winner post](https://www.linkedin.com/posts/nikhil-prajapati-883716287_smartindiahackathon-sih2025-sihwinner-activity-7405616169526829057-0AP3) | B-001, originality risk | Non-organizer evidence | CORROBORATIVE |
| SRC-GOV-005 | [Independent SIH25160 winner post](https://www.linkedin.com/posts/tanishq-ingole-161a7926b_sih2025-sihwinner-smartindiahackathon-activity-7405657699692097536-efOC) | B-001, originality risk | Non-organizer evidence | CORROBORATIVE |
| SRC-GOV-006 | [GitHub issue/project planning](https://docs.github.com/en/issues/tracking-your-work-with-issues/learning-about-issues/planning-and-tracking-work-for-your-team-or-project) | PROJECT_CONTROL, WORKSTREAMS | Workflow guidance, not project evidence | CONFIRMED |
| SRC-GOV-007 | [GitHub Projects best practices](https://docs.github.com/en/issues/planning-and-tracking-with-projects/learning-about-projects/best-practices-for-projects) | PROJECT_CONTROL, WORKSTREAMS | Workflow guidance, not project evidence | CONFIRMED |
| SRC-GOV-008 | [NASA requirements verification matrix](https://www.nasa.gov/reference/appendix-d-requirements-verification-matrix/) | NFR-006, TRACEABILITY | Adapted leanly; BlockFire does not claim NASA compliance | CONFIRMED |
| SRC-GOV-009 | [NASA bidirectional traceability](https://swehb.nasa.gov/spaces/SWEHBVD/pages/102695427/SWE-052%2B-%2BBidirectional%2BTraceability) | NFR-006, T-PLAN-001 | Same boundary | CONFIRMED |
**Blocked source gap:** B-001/P0-W01 still require an official SIH 2026 problem statement/rules record. No such authoritative source was found in the 2026-07-26 search, so this is a blocker—not a source entry.

Result: the project is being developed during 2026, but it is not yet documented as an official “SIH 2026 SIH25160 submission.” Current developer count is an engineering assignment; organizer team-eligibility rules remain separate.

## Zero Trust and API security

| ID | Source/version | Supports | Limitation | Status |
|---|---|---|---|---|
| SRC-ZT-001 | [NIST SP 800-207, final](https://csrc.nist.gov/pubs/sp/800/207/final) | ADR-001, ADR-005, FR-008, FR-009, CLM-007 | Supports selected principles and PE/PA/PEP mapping, not a universal trust score or compliance claim | CONFIRMED |
| SRC-ZT-002 | [NIST ZTA implementation architecture](https://pages.nist.gov/zero-trust-architecture/VolumeB/architecture.html) | ARCHITECTURE, ADR-005 | Reference architecture, not proof of BlockFire completeness | CONFIRMED |
| SRC-ZT-003 | [NIST Zero Trust takeaways](https://pages.nist.gov/zero-trust-architecture/VolumeB/ZeroTrustTakeaways.html) | CLM-007, NFR-009 | Principles/continuous improvement, not a product score | CONFIRMED |
| SRC-ZT-004 | [CISA Zero Trust Maturity Model 2.0](https://www.cisa.gov/sites/default/files/2023-04/CISA_Zero_Trust_Maturity_Model_Version_2_508c.pdf) | PRD context, ADR-005 | Enterprise maturity model; prototype does not claim maturity level | CONFIRMED |
| SRC-API-001 | [OWASP API6:2023 sensitive business flows](https://owasp.org/API-Security/editions/2023/en/0xa6-unrestricted-access-to-sensitive-business-flows/) | ADR-009, FR-016 | Supports caps/flow protection; not full authn/authz by itself | CONFIRMED |
| SRC-API-002 | [OWASP API5:2023 function-level authorization](https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/) | ADR-009, FR-016, T-SEC-002 | Authorization guidance | CONFIRMED |
| SRC-API-003 | [OWASP API2:2023 broken authentication](https://owasp.org/API-Security/editions/2023/en/0xa2-broken-authentication/) | ADR-009, FR-016, T-SEC-002 | Authentication guidance | CONFIRMED |
| SRC-API-004 | [OWASP SSRF prevention](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html) | ADR-009, T-SEC-003 | Relevant only if server-side network targets/URLs can be influenced; BlockFire removes arbitrary target input | CONFIRMED |
| SRC-API-005 | [OWASP threat modeling](https://cheatsheetseries.owasp.org/cheatsheets/Threat_Modeling_Cheat_Sheet.html) | SECURITY_THREAT_MODEL | Method guidance, not a completed security proof | CONFIRMED |

## Mininet, OVS, enforcement, and lab safety

| ID | Source/version | Supports | Limitation | Status |
|---|---|---|---|---|
| SRC-NET-001 | [Mininet overview](https://mininet.org/overview/) | FR-001, FR-002, COMPUTE_POLICY | Emulation properties, not production-network equivalence | CONFIRMED |
| SRC-NET-002 | [Mininet walkthrough](https://mininet.org/walkthrough/) | P0-W08, lab cleanup | Generic `mn -c` is broad and is permitted only in the dedicated VM | CONFIRMED |
| SRC-NET-003 | [Mininet VM/download guidance](https://mininet.org/download/) | ADR-008, B-002 | Supports VM path; does not freeze current working versions | CONFIRMED |
| SRC-NET-004 | [Mininet release history](https://github.com/mininet/mininet/releases) | ADR-008, B-002 | Old latest tag increases need for local smoke evidence | CONFIRMED |
| SRC-NET-005 | [OVS basic configuration and SPAN](https://docs.openvswitch.org/en/stable/faq/configuration/) | FR-003, capture placement | Mirror configuration does not prove lossless capture | CONFIRMED |
| SRC-NET-006 | [OVS `ovs-tcpdump`](https://docs.openvswitch.org/en/stable/ref/ovs-tcpdump.8/) | FR-003, P2-W03 | Capture behavior only; loss counters still require reconciliation | CONFIRMED |
| SRC-NET-007 | [OVS OpenFlow FAQ](https://docs.openvswitch.org/en/stable/faq/openflow/) | ADR-006, FR-012, FR-013 | Requires version-appropriate commands and effect probes | CONFIRMED |
| SRC-NET-008 | [OpenFlow 1.3.5 specification](https://opennetworking.org/wp-content/uploads/2014/10/openflow-switch-v1.3.5.pdf) | ADR-006, T-P0-002, barrier semantics | Barrier acknowledges processing order; it does not prove network effect | CONFIRMED |
| SRC-NET-009 | [`ovs-ofctl` manual](https://www.openvswitch.org/support/dist-docs/ovs-ofctl.8.html) | ADR-006, ADR-008, T-P0-002 | `-O OpenFlow13` must be explicit; exact installed behavior still needs smoke evidence | CONFIRMED |
| SRC-NET-010 | [nftables chain semantics](https://wiki.nftables.org/wiki-nftables/index.php/Configuring_chains) | ADR-006 correction | Explains why host `FORWARD` is not the core OVS PEP | CONFIRMED |
| SRC-NET-011 | [NIST Rules of Engagement glossary](https://csrc.nist.gov/glossary/term/Rules_of_Engagement) | FR-002, NFR-003 | General authorization principle | CONFIRMED |
| SRC-NET-012 | [NIST Cyber Range guide](https://www.nist.gov/system/files/documents/2023/09/29/The%20Cyber%20Range_A%20Guide.pdf) | FR-002, SECURITY_THREAT_MODEL | General range guidance; not a BlockFire accreditation | CONFIRMED |
| SRC-NET-013 | [Ryu maintenance notice](https://github.com/faucetsdn/ryu#readme) | ADR-008 | Upstream explicitly says Ryu is not currently maintained | CONFIRMED |
| SRC-NET-014 | [OS-Ken components page](https://docs.openstack.org/os-ken/latest/components.html) | ADR-008 compatibility risk | Describes older executable guidance that conflicts with current release notes | CONFIRMED |
| SRC-NET-015 | [OS-Ken 2026.1 release notes](https://docs.openstack.org/releasenotes/os-ken/2026.1.html) | ADR-008 | OS-Ken 4.0 removed `osken` and `osken-manager`; library use remains possible | CONFIRMED |

Result: direct, argument-vector-based `ovs-ofctl -O OpenFlow13` is the smallest core control path. A controller is promoted only for a measured reactive-event requirement. The Linux/Mininet/OVS combination is still gated by a successful reference-environment smoke test.

## Data, models, and reproducibility

| ID | Source/version | Supports | Limitation | Status |
|---|---|---|---|---|
| SRC-DATA-001 | [UNB CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html) | NFR-010, P3 external benchmark | Attack families are concentrated by day; grouped splits may lack coverage | CONFIRMED |
| SRC-DATA-002 | [UNSW-NB15 official page](https://research.unsw.edu.au/projects/unsw-nb15-dataset) | NFR-010, P3 external benchmark | Academic use stated; commercial use requires agreement | CONFIRMED |
| SRC-DATA-003 | [CIC-UNSW-NB15 derivative](https://www.unb.ca/cic/datasets/cic-unsw-nb15.html) | Optional same-extractor benchmark | Downsampling/unmatched-flow labeling prevents unquestioned ground-truth use | CONFIRMED |
| SRC-DATA-004 | [Corrected CICIDS2017 artifacts](https://intrusion-detection.distrinet-research.be/WTMC2021/tools_datasets.html) | ADR-003, DATA_SPEC limitations | Documents flow-construction/feature issues; does not define BlockFire semantics | CONFIRMED |
| SRC-DATA-005 | [CICFlowMeter feature reference](https://github.com/ahlashkari/CICFlowMeter/blob/master/ReadMe.txt) | Semantic comparison only | Moving `master` is not a pinned authority; pin a commit before using code or semantics | CORROBORATIVE |
| SRC-DATA-006 | [scikit-learn cross-validation](https://scikit-learn.org/stable/modules/cross_validation.html) | ADR-003, T-DATA-001, T-DATA-002 | Group choice remains project-specific | CONFIRMED |
| SRC-DATA-007 | [scikit-learn data-leakage pitfalls](https://scikit-learn.org/stable/common_pitfalls.html) | ADR-003, T-DATA-001, T-DATA-002 | General guidance | CONFIRMED |
| SRC-DATA-008 | [scikit-learn calibration](https://scikit-learn.org/stable/modules/calibration.html) | FR-006, T-ML-002 | Method selection still needs measured evidence | CONFIRMED |
| SRC-DATA-009 | [OpenOOD benchmark paper](https://proceedings.neurips.cc/paper_files/paper/2022/hash/d201587e3a84fc4761eadc743e9b3f35-Abstract-Datasets_and_Benchmarks.html) | ADR-001, FR-007, T-ML-003 | OOD benchmark discipline; not proof of real zero-day detection | CONFIRMED |
| SRC-DATA-010 | [Open-set intrusion recognition paper](https://arxiv.org/abs/1703.02244) | ADR-001, FR-007 | Research framing, not a guarantee for BlockFire | CONFIRMED |
| SRC-DATA-011 | [PyTorch reproducibility guidance](https://docs.pytorch.org/docs/stable/notes/randomness) | NFR-001 | Fixed seeds do not guarantee cross-platform bitwise identity | CONFIRMED |

Result: BlockFire-generated captures are the integrated-demo authority. Corrected external data may be a separate robustness benchmark, never a blind row-level merge or core-release dependency.

## Policy and reinforcement learning

| ID | Source/version | Supports | Limitation | Status |
|---|---|---|---|---|
| SRC-POL-001 | [Gymnasium custom environment guidance](https://gymnasium.farama.org/main/introduction/create_custom_env/) | ADR-004, T-POL-002 | An action must update state before the next transition/reward in a sequential environment | CONFIRMED |
| SRC-POL-002 | [Contextual-bandit formulation](https://arxiv.org/abs/1106.2369) | ADR-004 | Assumes chosen-action reward; all-action counterfactual loss is better treated as cost-sensitive supervision | CONFIRMED |
| SRC-POL-003 | [D4RL offline-RL evaluation](https://arxiv.org/abs/2004.07219) | ADR-004, P4 | Demonstrates offline-RL evaluation difficulty; not a BlockFire benchmark | CONFIRMED |

Result: deterministic cost matrix first, cost-sensitive supervised policy when all action losses are defined, contextual bandit only with genuine bandit feedback, and PPO only with accepted action-dependent transitions.

## Audit, Fabric, and IPFS

| ID | Source/version | Supports | Limitation | Status |
|---|---|---|---|---|
| SRC-AUD-001 | [OWASP Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html) | ADR-007, FR-014 | Supports tamper detection/protected copies; does not prove pre-log completeness | CONFIRMED |
| SRC-AUD-002 | [RFC 8785 JCS](https://www.rfc-editor.org/rfc/rfc8785.html) | ADR-007, canonical hashes/signatures | Canonicalization only; BlockFire’s domain-separated construction is project-specific | CONFIRMED |
| SRC-AUD-003 | [RFC 9162 Certificate Transparency](https://www.rfc-editor.org/rfc/rfc9162.html) | P7 Merkle option | CT inclusion/consistency semantics do not arise automatically in a custom log | CONFIRMED |
| SRC-AUD-004 | [Hyperledger Fabric ledger](https://hyperledger-fabric.readthedocs.io/en/release-2.5/ledger/ledger.html) | P7 | Distributed-ledger properties only when the deployment actually provides independent parties | CONFIRMED |
| SRC-AUD-005 | [Fabric membership](https://hyperledger-fabric.readthedocs.io/en/latest/membership/membership.html) | P7 trust boundary | Same limitation | CONFIRMED |
| SRC-AUD-006 | [Fabric test network](https://hyperledger-fabric.readthedocs.io/en/latest/test_network.html) | P7 | Educational/test network, not production blueprint | CONFIRMED |
| SRC-AUD-007 | [Fabric deployment overview](https://hyperledger-fabric.readthedocs.io/en/latest/deployment_guide_overview.html) | P7 scope | Documents deployment complexity | CONFIRMED |
| SRC-AUD-008 | [IPFS persistence](https://docs.ipfs.tech/concepts/persistence/) | P7 | CID does not guarantee persistence; pinning is required | CONFIRMED |
| SRC-AUD-009 | [IPFS privacy and encryption](https://docs.ipfs.tech/concepts/privacy-and-encryption/) | P7 | Content/routing privacy requires explicit protection | CONFIRMED |
| SRC-AUD-010 | [RFC 8032 EdDSA](https://www.rfc-editor.org/rfc/rfc8032.html) | ADR-007, FR-014 | Defines pure Ed25519 and test vectors; BlockFire still must publish its own canonical message vector | CONFIRMED |

Result: the core is a JCS/SHA-256 sequential event chain plus a host-retained Ed25519 checkpoint. Merkle/Fabric/IPFS remain separately promotable P7 work.

## Practitioner and Reddit stress tests

| ID | Discussion | Planning issue tested | Status |
|---|---|---|---|
| SRC-PRAC-001 | [Hackathon cyber explanation for non-specialist judges](https://www.reddit.com/r/hackathon/comments/1nx4rmh) | Keep demo narrative clear while retaining evidence | ANECDOTAL |
| SRC-PRAC-002 | [Mininet/OpenFlow project advice](https://www.reddit.com/r/networking/comments/kai1hv) | Verify real OVS effects in the VM | ANECDOTAL |
| SRC-PRAC-003 | [Zero Trust practitioner ambiguity](https://www.reddit.com/r/networking/comments/lkq31i) | Avoid vendor-style “trust score” and compliance wording | ANECDOTAL |
| SRC-PRAC-004 | [Tamper-evident log weak points](https://www.reddit.com/r/Observability/comments/1rwm9vh/what_do_you_use_for_tamperevident_audit_logs/) | Disclose omission and compromised-ingest limitations | ANECDOTAL |
| SRC-PRAC-005 | [CICIDS PCAP/CSV mismatch discussion](https://www.reddit.com/r/netsecstudents/comments/1akertf) | Verify artifacts/extractor semantics | ANECDOTAL |
| SRC-PRAC-006 | [Action-independent state discussion](https://www.reddit.com/r/reinforcementlearning/comments/o2t6yd) | Challenge inappropriate RL framing | ANECDOTAL |
| SRC-PRAC-007 | [IPFS persistence misconception](https://www.reddit.com/r/ipfs/comments/1cai4h7) | Require pinning/availability language | ANECDOTAL |
| SRC-PRAC-008 | [ADR placement discussion](https://www.reddit.com/r/softwarearchitecture/comments/1dfo8tz/documenting_architecture_decision_records/) | Keep decisions versioned with the project | ANECDOTAL |

## Source-weighted conclusion

The best supported BlockFire plan is a narrow, safe, standards-mapped, auditable vertical slice. External opinions were used as adversarial review, never as authority. Additional technologies or claims remain optional until they demonstrate a required property with registered evidence.
