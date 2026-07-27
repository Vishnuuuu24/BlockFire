# BlockFire

BlockFire is a planned hackathon research prototype for explainable network threat evidence, policy decisions that map selected NIST SP 800-207 roles and principles, safe OVS enforcement, and tamper-evident audit verification in an isolated Mininet lab.

P0 is accepted. P1 has a locally verified, CI-safe replay vertical slice from a golden PCAP fixture through deterministic evidence and policy, `NullEnforcer`, and a tamper-evident audit/checkpoint result. P1 is awaiting owner acceptance; it is not a trained model, live OVS enforcement path, or measured security result.

Start with:

1. `AGENTS.md`
2. `docs/00_README.md`
3. `docs/PROJECT_STATUS.md`
4. `docs/RULES.md`
5. `docs/phases/P1_REPLAY_SLICE.md`

## Safety

Do not run attack generators or live enforcement outside the designated isolated Linux/Mininet environment. See `docs/SECURITY_THREAT_MODEL.md`.

## Current public-claim boundary

The project is a lab prototype. It does not yet claim production readiness, real zero-day detection, complete enterprise Zero Trust Architecture, immutable logs, or verified SIH 2026 problem-statement status.
