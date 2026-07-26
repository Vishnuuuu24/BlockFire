# Data Specification

## Data layers

| Layer | Artifact | Authority |
|---|---|---|
| Raw | PCAP plus scenario event log | Source evidence |
| Flow | `FlowRecordV1` | Packet-to-flow truth |
| Feature | `FlowFeaturesV1` | Persistent model-independent features |
| Transform | `ModelVectorManifest` | Model-specific encoding/scaling |
| Verdict | Threat/access-context records | Model/runtime evidence |
| Decision | Policy and enforcement records | System outcome |
| Audit | Canonical event chain plus signed external checkpoint | Integrity evidence |

## `FlowFeaturesV1`

The persistent schema contains these exact 30 numeric fields. Floating calculations use `float64`; model transforms may cast to `float32`. Standard deviations are population statistics (`ddof=0`). Packet length means captured IP-packet length in bytes, consistently in both paths.

| # | Field | Type/unit | Definition and missingness |
|---|---|---|---|
| 1 | `flow_duration_s` | float64 seconds | `max(last_packet-first_packet, 0)` |
| 2 | `total_fwd_packets` | uint64 packets | Originator-to-responder packet count |
| 3 | `total_bwd_packets` | uint64 packets | Responder-to-originator packet count |
| 4 | `total_fwd_bytes` | uint64 bytes | Sum of forward packet lengths |
| 5 | `total_bwd_bytes` | uint64 bytes | Sum of backward packet lengths |
| 6 | `fwd_pkt_len_mean_bytes` | float64 bytes | Mean forward length; 0 with `fwd_stats_valid=false` if empty |
| 7 | `fwd_pkt_len_std_bytes` | float64 bytes | Population standard deviation; 0 if fewer than 2 |
| 8 | `fwd_pkt_len_max_bytes` | uint32 bytes | Maximum; 0 if empty |
| 9 | `fwd_pkt_len_min_bytes` | uint32 bytes | Minimum; 0 if empty |
| 10 | `bwd_pkt_len_mean_bytes` | float64 bytes | Mean backward length; 0 with `bwd_stats_valid=false` if empty |
| 11 | `bwd_pkt_len_std_bytes` | float64 bytes | Population standard deviation; 0 if fewer than 2 |
| 12 | `flow_bytes_per_s` | float64 bytes/s | Total bytes divided by `rate_interval_s` |
| 13 | `flow_packets_per_s` | float64 packets/s | Total packets divided by `rate_interval_s` |
| 14 | `flow_iat_mean_s` | float64 seconds | Mean adjacent-packet delta in timestamp order; 0 with invalid flag if fewer than 2 |
| 15 | `flow_iat_std_s` | float64 seconds | Population standard deviation of flow IATs; 0 if fewer than 2 |
| 16 | `fwd_iat_mean_s` | float64 seconds | Mean forward IAT; 0 with invalid flag if fewer than 2 forward packets |
| 17 | `fwd_iat_std_s` | float64 seconds | Population standard deviation of forward IATs |
| 18 | `bwd_iat_mean_s` | float64 seconds | Mean backward IAT; 0 with invalid flag if fewer than 2 backward packets |
| 19 | `bwd_iat_std_s` | float64 seconds | Population standard deviation of backward IATs |
| 20 | `syn_flag_count` | uint64 packets | TCP packets with SYN; 0 for non-TCP |
| 21 | `fin_flag_count` | uint64 packets | TCP packets with FIN; 0 for non-TCP |
| 22 | `rst_flag_count` | uint64 packets | TCP packets with RST; 0 for non-TCP |
| 23 | `psh_flag_count` | uint64 packets | TCP packets with PSH; 0 for non-TCP |
| 24 | `ack_flag_count` | uint64 packets | TCP packets with ACK; 0 for non-TCP |
| 25 | `urg_flag_count` | uint64 packets | TCP packets with URG; 0 for non-TCP |
| 26 | `down_up_packet_ratio` | float64 ratio | Backward/forward packet count; 0 with `ratio_valid=false` when forward count is 0 |
| 27 | `avg_pkt_size_bytes` | float64 bytes | Total bytes / total packets; 0 when empty |
| 28 | `init_win_bytes_fwd` | uint32 bytes | TCP window field in first forward TCP packet; 0 with `init_win_valid=false` for non-TCP/unseen |
| 29 | `active_mean_s` | float64 seconds | Mean duration of packet bursts separated by gaps above `idle_gap_threshold_s` |
| 30 | `idle_mean_s` | float64 seconds | Mean inter-burst gap above `idle_gap_threshold_s`; 0 with invalid flag if none |

`rate_interval_s = max(last_packet-first_packet, emission_period_s)`. Proposed defaults are `emission_period_s=1.0`, `rolling_horizon_s=5.0`, `idle_gap_threshold_s=1.0`, and `flow_idle_timeout_s=60.0`. These values are stored in the extractor manifest; changing them changes the extractor/model compatibility hash.

All 30 values are recomputed from packets inside the current half-open rolling snapshot, not accumulated over the lifetime of the conversation. The stable conversation state supplies identity/direction only. A new snapshot therefore drops packets that leave the five-second horizon. TCP flag counts include matching flags from both directions; direction-specific flag features do not exist in V1. UDP/ICMP/other traffic uses zero for TCP-only fields together with the relevant validity flag.

Active/idle calculation sorts the snapshot packets by capture timestamp, starts a new burst when the adjacent gap is strictly greater than `idle_gap_threshold_s`, uses `last-first` for each burst duration (a singleton burst has duration zero), and uses the separating adjacent gap as the idle duration. `active_mean_s` is valid when at least one packet exists; `idle_mean_s` is valid only when at least one separating gap exists. Snapshot eviction resets these calculations naturally because no lifetime counters enter the feature object.

`capture_completeness` is `COMPLETE | INCOMPLETE | UNKNOWN`, with separate observable reasons such as `capture_drop_observed`, `pcap_truncated`, `tcp_syn_start_observed`, and `termination_observed`. Missing SYN/termination evidence does not prove incompleteness for UDP/ICMP or a capture that started after the conversation; such cases are `UNKNOWN`. Incomplete/unknown snapshots may be retained for operational evidence but are excluded from training/evaluation unless an accepted manifest explicitly permits them. Golden fixtures cover SYN-start TCP, midstream TCP, tuple reuse after close/idle expiry, unidirectional UDP, ICMP null ports, an empty reverse direction, exact window boundaries, a zero-duration burst, an idle split, and an injected capture drop.

It also carries typed metadata, not counted in the 30:

- protocol: `tcp | udp | icmp | other`
- originator and responder addresses/ports
- service-port bucket: `well_known | registered | dynamic | none`
- capture/scenario ID
- window start/end and emitted-at timestamps
- schema version and extractor version

Validity flags are exact booleans: `fwd_stats_valid`, `bwd_stats_valid`, `flow_iat_valid`, `fwd_iat_valid`, `bwd_iat_valid`, `ratio_valid`, `init_win_valid`, `active_mean_valid`, and `idle_mean_valid`. Numeric zeros paired with `false` are placeholders, not observations, and model transforms add missingness indicators or imputation specified in their manifests.

## Model vectors

- The supervised transform encodes the 30 numeric values plus fitted categorical encodings. Its exact dimension is stored in the transform manifest and asserted at load time.
- The first anomaly model uses only the 30 scaled numeric values unless an ADR approves another contract.
- Scalers/encoders fit only on training captures.
- Artifact bundle includes ordered feature names, dtypes, imputation rules, scaler/encoder, schema hash, and training-data manifest hash.

## Windows and leakage control

- Snapshot cadence: one second, anchored to scenario-relative `t0 + n * emission_period_s` boundaries. Replay uses the capture manifest’s `t0`; live mode records `t0` when the scenario/capture session is armed.
- Rolling context: five seconds.
- Windows from the same capture/scenario are a single split group.
- Split assignment occurs before feature generation and before oversampling.
- Training, calibration, validation, and test scenarios are disjoint.
- Thresholds and fusion parameters use calibration/validation only.
- Test scenarios remain sealed until the evaluation command runs.
- SMOTE, if ever used, occurs only inside training folds. Class weighting is the preferred first baseline.

## Ground truth

Each generated event records:

- scenario and event IDs;
- generator/tool version;
- source/destination addresses and ports or explicit wildcards;
- protocol;
- planned and observed start/end timestamps;
- attack family and technique;
- expected target and impact;
- random seed;
- generator exit state.

Label matching uses the complete available flow key plus time and event ID. Ambiguous overlaps are marked `ambiguous`, not forced into an attack class.

## Boundary behavior

- A packet exactly at `window_start` is included; a packet exactly at `window_end` belongs to the next emission interval.
- The rolling snapshot uses `[window_end - rolling_horizon, window_end)`.
- Out-of-order packets within the configured lateness allowance are reordered by capture timestamp; later packets are counted in a late-packet metric and do not mutate already sealed snapshots.
- Retransmissions are packets and contribute to counts unless a future schema explicitly adds deduplication.
- Flow state created midstream is marked `direction_inferred`.
- Capture and replay implementations must match all non-wall-clock fields; timestamp comparisons use declared tolerance.

## Dataset policy

### BlockFire captures

Primary data for the integrated demo because capture, feature, label, and runtime domains match.

### CIC-IDS2017

An external benchmark with PCAPs and more than 80 CICFlowMeter features. It is not blindly merged into `FlowFeaturesV1`. Preferred options:

1. re-extract selected raw PCAPs with the BlockFire extractor; or
2. evaluate a dataset-native benchmark model separately.

Any common-feature adapter requires semantic and unit verification.

### UNSW-NB15

An external generalization benchmark with 49 published features and separate academic-use terms. It remains separate unless a verified adapter and license record exist.

## Taxonomy

The core taxonomy is:

- benign
- denial of service
- reconnaissance/scan
- credential attack
- exfiltration
- command-and-control-like beacon
- unknown anomaly
- ambiguous/unlabelled

Dataset-native labels map to this taxonomy only through a reviewed mapping table. `unknown anomaly` is an anomaly-system outcome, not a supervised class prediction.

## Evaluation sets

- `dev-smoke`: tiny fixtures; never used for headline metrics
- `train`: model fitting
- `calibration`: probability calibration and anomaly thresholds
- `validation`: model/policy selection
- `test-known`: unseen scenarios containing known families
- `test-unseen-family`: one family excluded from training/calibration
- `test-live-domain`: independently generated Mininet scenarios

## Provenance manifest minimum

`dataset_id`, source URL, retrieval time, checksum, license/terms, citation, raw size, record count, capture IDs, transformation commands, schema version, split assignment, known limitations, and deletion procedure.
