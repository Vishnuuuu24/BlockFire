# P7 — Optional Distributed Evidence and Future Innovation

**Entry:** P6 core release cannot be destabilized

## Candidates

### Fabric checkpoint adapter

- Two represented organizations: operator and independent auditor/SOC.
- One peer per organization and test-network orderer.
- Both organizations endorse checkpoint writes.
- Store node, range, Merkle root, schema version, and optional evidence CID only.
- Label it a Fabric test-network proof of concept.

### IPFS evidence bundle

- Synthetic/sanitized evidence only.
- Encrypt before add.
- Pin and record retention.
- Keep keys outside IPFS/Fabric.
- Verify retrieval, hash, decryption, and pin state.
- State that a CID does not guarantee availability or confidentiality.

### Learned-response simulator

Expand validated action-dependent scenarios and compare policy generalization.

### Collaborative threat intelligence

Define signed, schema-versioned indicators and privacy constraints before transport.

## Exit rule

Each optional candidate has its own acceptance evidence and may be abandoned without weakening the accepted core release.

