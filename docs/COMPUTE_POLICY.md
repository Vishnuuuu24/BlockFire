# Compute and Environment Policy

## Environment classes

| Class | Intended work | Privilege |
|---|---|---|
| macOS developer host | Docs, frontend, replay, unit tests, model experiments | No Mininet/OVS assumptions |
| Linux reference VM/host | Mininet, OVS capture, live enforcement, attack scenarios | Controlled `sudo` for enumerated commands |
| CI | Lint, unit tests, replay integration, schema/data checks | No live attack or host firewall mutation |
| Optional GPU runtime | Autoencoder/PPO experiments if needed | No production data or secrets |

## Reference environment gate

The selected Linux environment must record:

- OS and kernel;
- CPU/RAM/storage;
- Python and package lock;
- Mininet and OVS versions;
- OpenFlow protocol configuration;
- virtualization/network adapter mode;
- exact smoke commands and outputs.

No version is “supported” until this gate passes.

## Privilege boundary

Allowed privileged operations are limited to:

- start/stop Mininet;
- create/remove the project topology;
- configure project-owned OVS mirror, meter, and flow entries;
- capture traffic on project interfaces;
- run the verified cleanup command.

The application API does not accept arbitrary privileged shell commands.

## Storage classes

| Data | Default location | Git |
|---|---|---|
| Source/docs/tests | Repository | Tracked |
| Raw datasets/PCAP | Configured external data root | Ignored |
| Processed features | External/generated data root | Ignored except tiny fixtures |
| Models/checkpoints | Artifact root | Ignored; manifest tracked |
| Reports/plots | Generated evidence bundle | Selected release artifacts only |
| Runtime/audit logs | Runtime evidence root | Ignored; sanitized fixtures allowed |
| Secrets/tokens/keys | OS secret/env path outside repository | Never tracked |

## Dataset acquisition

Downloads require:

- source and terms review;
- free-space check;
- checksum;
- retrieval log;
- explicit destination;
- no automatic re-download during ordinary tests.

## GPU policy

GPU use is optional until a measured CPU baseline fails a requirement. Every training run must support periodic checkpoints where meaningful and log device, seed, duration, peak memory, and termination state.

## Network safety

The lab uses host-only or otherwise isolated networking. NAT may be enabled only for controlled package installation and must not provide a route from attacker namespaces to public targets during scenarios.

