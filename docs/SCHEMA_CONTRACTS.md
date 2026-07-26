# Schema Contracts

All contracts are strict, versioned Pydantic models. Unknown fields fail validation at trust boundaries. Exact JSON Schema files will be generated from code and registered as evidence.

## Common fields

Every runtime record carries:

- `schema_name`
- `schema_version`
- `record_id`
- `correlation_id`
- `created_at_utc`
- `producer_version`

Timestamps are timezone-aware UTC. Scores include their interpretation; not every `[0,1]` value is a probability.

## `FlowRecordV1`

- capture/scenario/window identifiers
- tuple-level `conversation_key_id`, assembler-issued `flow_instance_seq`, specific `flow_instance_id`, and per-emission `snapshot_id`
- originator/responder IP and port
- protocol
- first/last packet time
- emission time
- forward/backward packet summaries
- completeness and validity flags
- capture-loss/degraded metadata and capture placement

The identifier fields use the RFC 8785 JCS hashing profiles in `ARCHITECTURE.md`; raw delimiter-free concatenation is forbidden.

## `FlowFeaturesV1`

- `flow_record_id`
- ordered 30-feature numeric object defined in `DATA_SPEC.md`
- protocol and service-port category
- missingness/validity flags
- extractor and schema hash

## `ThreatVerdictV1`

- calibrated `known_attack_probability`
- known-class probability map
- `predicted_class`: known class, `BENIGN`, or `UNKNOWN`
- `anomaly_score`
- `anomaly_percentile`
- `ood_flag`
- `risk_score` with explicit `risk_score_kind`
- model, calibration, threshold, transform, and data-manifest versions
- reason codes and latency

Anomaly percentile is not called an attack probability. A supervised closed-set classifier cannot independently emit `UNKNOWN`; the orchestration rule does so from abstention/OOD evidence.

## `AccessContextVerdictV1`

- subject identity evidence and freshness
- device posture evidence and freshness
- behavior deviation evidence
- network/environment context
- `access_context_risk`
- normalized inputs, policy/source versions, reason codes, and latency

Resource criticality is not part of this contract.

Initial context-source contract:

| Signal | Source | Freshness/missing behavior |
|---|---|---|
| Identity | Seeded subject/session registry | Unknown/expired never gains trust; reason `IDENTITY_UNKNOWN` or `AUTH_STALE` |
| Device | Seeded host/device posture registry | Unknown/unhealthy increases risk; reason `DEVICE_UNKNOWN` or `POSTURE_FAIL` |
| Behavior | Rolling per-source/service baseline | Cold start is neutral/no bonus with `BEHAVIOR_UNAVAILABLE`; deviation emits `BEHAVIOR_DEVIATION` |
| Network/environment | Topology/zone and request metadata | Missing zone is high risk; cross-zone and policy mismatch have explicit reasons |

Freshness durations are named configuration fields stored in the context-policy manifest. P0 golden fixtures freeze their proposed values before implementation.

## `AssetContextV1`

- asset/service identity
- zone
- criticality
- confidentiality/integrity/availability sensitivity
- allowed subject/device classes
- registry version

## `PolicyContextV1`

- references to flow, threat, access-context, and asset records
- active enforcement state
- service-health/load state
- historical counters with time horizon
- time-of-day sine and cosine
- context-schema hash

Fields are named. Positional observations are generated only inside a versioned model transform.

## `PolicyDecisionV1`

- action: `ALLOW | BLOCK | RATE_LIMIT | QUARANTINE`
- TTL and scope
- policy kind/version
- deterministic rule path or learned-policy artifact
- reason codes
- action probability or policy margin when meaningful
- fallback/safety-override state

Deterministic precedence is:

1. protected management/control safety rule;
2. baseline forbidden source-resource/service path;
3. `EVIDENCE_UNAVAILABLE` degraded rule by resource impact;
4. known-attack threshold;
5. OOD/anomaly threshold;
6. access-context risk rule;
7. baseline ALLOW.

Thresholds are selected on validation evidence and versioned. Golden fixtures cover every branch and conflict.

## `EnforcementResultV1`

- decision ID and action ID
- backend and enforcement-point identity
- requested/applied/verified state
- OVS cookie, table, priority, meter, and match
- barrier request/reply times
- probe result
- expiry/revocation state
- error code without secret-bearing raw shell text

## `AuditEventV1`

- event sequence and type
- event and ingest timestamps
- actor/node
- referenced record IDs and version hashes
- requested and observed action/result
- canonical payload hash
- previous event hash
- event hash

## `SignedCheckpointV1`

- node/log ID
- last event sequence and final event hash
- previous checkpoint hash and checkpoint hash
- receiver-assigned created time
- hash/signature algorithms
- signer/key ID and signature
- optional external anchor reference

The core contract is a signed chain checkpoint. Merkle tree heads are a separate P7 schema if implemented.

Core cryptographic profile:

- JCS/I-JSON per RFC 8785;
- SHA-256 hashes with an ASCII domain tag followed by NUL;
- sequence encoded as unsigned 64-bit big-endian;
- hashes represented as 32 raw bytes for hashing and lowercase hex in JSON;
- Ed25519 checkpoint signatures;
- pure Ed25519 per RFC 8032; raw 32-byte public key and raw 64-byte signature encoded as lowercase hex in JSON;
- one release-pinned public key/key ID;
- host receiver rejects rollback and wrong prior-checkpoint linkage.

## Compatibility policy

- Patch changes may add documentation only.
- Additive optional fields require a minor version.
- Removed, renamed, retyped, reinterpreted, reordered model inputs, or changed units require a major version and migration.
- Artifact loading compares schema and transform hashes before deserialization.
