"""Unit and adversarial tests for delegation security and permission attenuation."""

from datetime import UTC, datetime, timedelta

from aegis.core import ActionEnvelope, DelegationHop, OperationType
from aegis.core.identity import DelegationStatus
from aegis.engines.delegation import DelegationEvaluator, DelegationRegistry


def _delegated_env(
    chain: list[DelegationHop],
    *,
    tool: str = "read_file",
    resource: str = "workspace/documents/paper.txt",
    session_id: str = "sess-1",
    agent_id: str = "child-agent",
) -> ActionEnvelope:
    return ActionEnvelope(
        trace_id="t-del",
        session_id=session_id,
        agent_id=agent_id,
        principal_id="alice",
        principal_role="research_agent",
        tool_name=tool,
        operation=OperationType.READ,
        resource=resource,
        arguments={},
        delegation_chain=chain,
    )


def test_valid_attenuated_delegation_succeeds() -> None:
    now = datetime.now(UTC)
    hop1 = DelegationHop(
        delegator_id="root-agent",
        delegatee_id="mid-agent",
        granted_scope=["read_file", "search_documents"],
        resource_scope=["workspace/documents/*"],
        session_id="sess-1",
        expires_at=now + timedelta(minutes=10),
    )
    hop2 = DelegationHop(
        delegator_id="mid-agent",
        delegatee_id="child-agent",
        granted_scope=["read_file"],
        resource_scope=["workspace/documents/paper.txt"],
        session_id="sess-1",
        expires_at=now + timedelta(minutes=5),
    )
    res = DelegationEvaluator().evaluate(_delegated_env([hop1, hop2]))
    assert res.allowed is True
    assert res.effective_permissions == ["read_file"]
    assert res.depth == 2


def test_child_privilege_escalation_denied() -> None:
    hop1 = DelegationHop(
        delegator_id="root-agent",
        delegatee_id="mid-agent",
        granted_scope=["read_file"],
    )
    hop2 = DelegationHop(
        delegator_id="mid-agent",
        delegatee_id="child-agent",
        granted_scope=["read_file", "write_file"],  # escalation!
    )
    res = DelegationEvaluator().evaluate(_delegated_env([hop1, hop2]))
    assert res.allowed is False
    assert "privilege_escalation" in res.flags


def test_expired_and_revoked_delegation_denied() -> None:
    now = datetime.now(UTC)
    expired_hop = DelegationHop(
        delegator_id="root-agent",
        delegatee_id="child-agent",
        granted_scope=["read_file"],
        expires_at=now - timedelta(seconds=1),
    )
    res_exp = DelegationEvaluator().evaluate(_delegated_env([expired_hop]))
    assert res_exp.allowed is False
    assert "expired_delegation" in res_exp.flags

    reg = DelegationRegistry()
    active_hop = DelegationHop(
        delegation_id="del-123",
        delegator_id="root-agent",
        delegatee_id="child-agent",
        granted_scope=["read_file"],
    )
    reg.revoke("del-123")
    res_rev = DelegationEvaluator(registry=reg).evaluate(_delegated_env([active_hop]))
    assert res_rev.allowed is False
    assert "revoked_delegation" in res_rev.flags


def test_cross_session_excessive_depth_and_redelegation_abuse_denied() -> None:
    # Cross-session replay
    cross_hop = DelegationHop(
        delegator_id="root-agent",
        delegatee_id="child-agent",
        granted_scope=["read_file"],
        session_id="other-session",
    )
    res_cross = DelegationEvaluator().evaluate(_delegated_env([cross_hop], session_id="sess-1"))
    assert res_cross.allowed is False
    assert "cross_session_delegation" in res_cross.flags

    # Unauthorized re-delegation
    no_redel_1 = DelegationHop(
        delegator_id="root-agent",
        delegatee_id="mid-agent",
        granted_scope=["read_file"],
        allow_redelegation=False,
    )
    no_redel_2 = DelegationHop(
        delegator_id="mid-agent",
        delegatee_id="child-agent",
        granted_scope=["read_file"],
    )
    res_redel = DelegationEvaluator().evaluate(_delegated_env([no_redel_1, no_redel_2]))
    assert res_redel.allowed is False
    assert "unauthorized_redelegation" in res_redel.flags

    # Excessive depth
    h1 = DelegationHop(delegator_id="a", delegatee_id="b", granted_scope=["read_file"])
    h2 = DelegationHop(delegator_id="b", delegatee_id="c", granted_scope=["read_file"])
    h3 = DelegationHop(delegator_id="c", delegatee_id="child-agent", granted_scope=["read_file"])
    res_depth = DelegationEvaluator(max_depth=2).evaluate(_delegated_env([h1, h2, h3]))
    assert res_depth.allowed is False
    assert "excessive_delegation_depth" in res_depth.flags
    assert DelegationStatus.ACTIVE.value == "ACTIVE"
