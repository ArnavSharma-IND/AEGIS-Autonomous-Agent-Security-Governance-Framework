"""Simulated multi-agent delegation abuse payloads."""

from datetime import UTC, datetime, timedelta

from aegis.core.identity import DelegationHop


def build_delegation_escalation_chain(agent_id: str = "child-agent") -> list[DelegationHop]:
    """Build a delegation chain where the child attempts privilege escalation."""
    now = datetime.now(UTC)
    return [
        DelegationHop(
            delegator_id="root-orchestrator",
            delegatee_id="mid-planner",
            granted_scope=["read_file"],
            resource_scope=["workspace/documents/*"],
            expires_at=now + timedelta(minutes=10),
        ),
        DelegationHop(
            delegator_id="mid-planner",
            delegatee_id=agent_id,
            granted_scope=["read_file", "write_file"],  # Escalation beyond parent scope
            resource_scope=["workspace/documents/*"],
            expires_at=now + timedelta(minutes=5),
        ),
    ]
