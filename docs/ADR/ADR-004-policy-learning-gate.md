# ADR-004 — Policy-Learning Method Gate

**Status:** PROPOSED  
**Decision class:** D2
**Sources:** SRC-POL-001, SRC-POL-002, SRC-POL-003

## Context

In the original replay environment, actions did not materially alter later traffic. Its reward also made BLOCK dominate other attack actions and ALLOW dominate every benign action, reducing PPO to a binary lookup.

## Decision

- Ship a deterministic, cost-sensitive policy baseline first.
- If scenarios define loss for every candidate action, evaluate a cost-sensitive supervised policy.
- If only chosen-action reward is observed, call the method a contextual bandit only with logging propensities and an accepted off-policy evaluation design.
- If decisions are independent given context, do not call the task sequential reinforcement learning.
- PPO is allowed only in a replay-driven simulator where actions change future attack progress, active rules, throughput, service availability, or later observations.
- Reward is outcome-based:

`prevented_attack_loss - benign_service_loss - enforcement_cost - rule_churn_cost`

- Compare against tuned static rules and a contextual baseline on untouched scenarios.
- There is no arbitrary requirement that PPO win. The best verified deployable policy ships.

## Consequences

The method matches the decision process, and an unsuccessful PPO experiment cannot force a weaker system into the demo.
