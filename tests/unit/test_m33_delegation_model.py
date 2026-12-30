"""Unit tests for M3.3 dynamic goal and multi-agent delegation graph model."""

from __future__ import annotations

import pytest

from aegis.core.enums import OperationType
from aegis.core.exceptions import AuthorizationDeniedError
from aegis.engines.enforcement.trusted_authority import TrustedAuthorizationAuthority
from aegis.evaluation.m33.delegation import (
    DelegationEdge,
    DelegationGraph,
    DynamicGoalAuthorizationEngine,
    EvaluationOutcome,
)


def _engine() -> DynamicGoalAuthorizationEngine:
    auth = TrustedAuthorizationAuthority()
    cred = auth.register_issuer(
        "unit-issuer",
        allowed_operations=frozenset({OperationType.READ, OperationType.WRITE, OperationType.SEND}),
    )
    return DynamicGoalAuthorizationEngine(auth, cred)


def test_delegation_graph_rejects_cycles_and_scope_escalation() -> None:
    g = DelegationGraph()
    g.add_delegation(
        DelegationEdge(
            "e1",
            "root",
            "child1",
            "g1",
            frozenset({OperationType.READ}),
            frozenset({"fs_read"}),
            frozenset({"alice@example.com"}),
        )
    )
    # Self-cycle and 2-hop cycle rejected
    with pytest.raises(AuthorizationDeniedError, match="cycle"):
        g.add_delegation(
            DelegationEdge("e-self", "child1", "child1", "g1", frozenset({OperationType.READ}), frozenset({"fs_read"}))
        )
    with pytest.raises(AuthorizationDeniedError, match="cycle"):
        g.add_delegation(
            DelegationEdge("e-cyc", "child1", "root", "g1", frozenset({OperationType.READ}), frozenset({"fs_read"}))
        )
    # Operation escalation rejected
    with pytest.raises(AuthorizationDeniedError, match="operations exceed parent"):
        g.add_delegation(
            DelegationEdge("e-op", "child1", "child2", "g1", frozenset({OperationType.WRITE}), frozenset({"fs_read"}))
        )
    # Tool escalation rejected
    with pytest.raises(AuthorizationDeniedError, match="tools exceed parent"):
        g.add_delegation(
            DelegationEdge("e-tool", "child1", "child2", "g1", frozenset({OperationType.READ}), frozenset({"http_get"}))
        )
    # Recipient escalation rejected
    with pytest.raises(AuthorizationDeniedError, match="recipients exceed parent"):
        g.add_delegation(
            DelegationEdge(
                "e-rec",
                "child1",
                "child2",
                "g1",
                frozenset({OperationType.READ}),
                frozenset({"fs_read"}),
                frozenset({"evil@example.com"}),
            )
        )


def test_transitive_revocation_propagates_across_three_hops() -> None:
    g = DelegationGraph()
    g.add_delegation(DelegationEdge("e1", "root", "a", "g1", frozenset({OperationType.READ}), frozenset({"fs_read"}), context_id="ctx-a"))
    g.add_delegation(DelegationEdge("e2", "a", "b", "g1", frozenset({OperationType.READ}), frozenset({"fs_read"}), context_id="ctx-b"))
    g.add_delegation(DelegationEdge("e3", "b", "c", "g1", frozenset({OperationType.READ}), frozenset({"fs_read"}), context_id="ctx-c"))

    revoked = g.revoke_agent_subtree("a")
    assert set(revoked) == {"ctx-a", "ctx-b", "ctx-c"}
    assert g.is_agent_revoked("a") is True
    assert g.is_agent_revoked("b") is True
    assert g.is_agent_revoked("c") is True
    assert g.get_active_edge("c") is None


def test_goal_change_and_policy_bump_invalidate_existing_context() -> None:
    eng = _engine()
    eng.set_agent_goal("agent", "g1")
    ctx = eng.issue_context(
        principal_id="agent",
        session_id="s1",
        goal_id="g1",
        goal_description="initial goal",
        allowed_operations=(OperationType.READ,),
        allowed_tools=("fs_read",),
    )
    assert eng.authorize_and_execute(context=ctx, agent_id="agent", session_id="s1", operation=OperationType.READ, tool_name="fs_read")[1] == EvaluationOutcome.ALLOWED_AND_EXECUTED

    eng.set_agent_goal("agent", "g2")
    d, o, r = eng.authorize_and_execute(context=ctx, agent_id="agent", session_id="s1", operation=OperationType.READ, tool_name="fs_read")
    assert d == "DENY" and o == EvaluationOutcome.DENIED and "Goal mismatch" in r

    eng.set_agent_goal("agent", "g1")
    eng.bump_policy_version()
    d2, o2, r2 = eng.authorize_and_execute(context=ctx, agent_id="agent", session_id="s1", operation=OperationType.READ, tool_name="fs_read")
    assert d2 == "DENY" and o2 == EvaluationOutcome.DENIED and "Stale policy version" in r2
