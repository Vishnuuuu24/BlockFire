# P4 — Policy Comparison and Optional Learning

**Entry:** P2 enforcement outcomes and P3 evidence contracts accepted

## Objective

Select the strongest verified decision policy without forcing an unsuitable RL algorithm.

## Work

- P4-W01 Define security loss, service loss, action cost, and rule-churn cost.
- P4-W02 Tune deterministic decision matrix on validation scenarios.
- P4-W03 Implement always-allow, always-block, random, and oracle ceilings.
- P4-W04 Train/evaluate a cost-sensitive supervised policy using out-of-fold detector evidence when every candidate action has a defined counterfactual cost.
- P4-W05 Decide whether action-dependent sequential dynamics exist.
- P4-W06 If only chosen-action feedback exists, require logging propensities and an off-policy evaluation design before admitting a contextual bandit; if sequential dynamics exist, implement and validate the response simulator.
- P4-W07 Train PPO only after environment-check, transition, and baseline gates pass.
- P4-W08 Compare policies on untouched scenarios using security/service trade-offs and confidence intervals.
- P4-W09 Select the deployment policy; record non-selected experiments honestly.

## Exit gate

The selected policy has the best defensible trade-off among deployable candidates. PPO may be experimental or absent without failing the phase.
