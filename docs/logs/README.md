# Logs

These files are compact human indexes. Machine-readable run telemetry belongs in immutable evidence bundles or append-only JSONL once implementation begins.

Rules:

- append only;
- one run/integration attempt per row;
- never reuse a run ID;
- preserve failures and interruptions;
- link large artifacts by manifest/hash rather than embedding them.

