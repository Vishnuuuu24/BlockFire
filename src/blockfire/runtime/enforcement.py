"""P1-W05 CI-safe NullEnforcer.

It persists no host or OVS state.  The returned contract explicitly records
that the replay action was requested but neither applied nor verified.
"""

from __future__ import annotations

from uuid import NAMESPACE_URL, uuid5

from blockfire.contracts.policy import (
    AppliedState,
    EnforcementBackend,
    EnforcementResultV1,
    PolicyDecisionV1,
    RequestedState,
    VerifiedState,
)


class NullEnforcer:
    """The only P1 enforcer; safe in CI, macOS, and Linux replay."""

    backend_id = "replay-null-enforcer-v1"

    def apply(self, decision: PolicyDecisionV1) -> EnforcementResultV1:
        return EnforcementResultV1(
            record_id=uuid5(NAMESPACE_URL, f"blockfire/p1/null-enforcement/{decision.record_id}"),
            correlation_id=decision.correlation_id,
            created_at_utc=decision.decided_at_utc,
            producer_version=self.backend_id,
            decision_id=decision.record_id,
            action_id=uuid5(NAMESPACE_URL, f"blockfire/p1/action/{decision.record_id}"),
            requested_action=decision.action,
            backend=EnforcementBackend.NULL,
            enforcement_point_id="replay-null",
            requested_state=RequestedState.REQUESTED,
            applied_state=AppliedState.NOT_APPLIED,
            verified_state=VerifiedState.NOT_VERIFIED,
        )
