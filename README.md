# BlockFire

BlockFire is a planned hackathon research prototype for explainable network threat evidence, policy decisions that map selected NIST SP 800-207 roles and principles, safe OVS enforcement, and tamper-evident audit verification in an isolated Mininet lab.

Implementation has not started. The current repository artifacts define a three-pass-audited execution plan; P0 owner/environment acceptance is still pending. The documents are not evidence of a working firewall or measured model performance.

Start with:

1. `AGENTS.md`
2. `docs/00_README.md`
3. `docs/PROJECT_STATUS.md`
4. `docs/RULES.md`
5. `docs/phases/P0_CONTRACT_FREEZE.md`

## Safety

Do not run attack generators or live enforcement outside the designated isolated Linux/Mininet environment. See `docs/SECURITY_THREAT_MODEL.md`.

## Current public-claim boundary

The project is a lab prototype. It does not yet claim production readiness, real zero-day detection, complete enterprise Zero Trust Architecture, immutable logs, or verified SIH 2026 problem-statement status.
