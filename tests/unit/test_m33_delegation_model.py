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

_R = frozenset({OperationType.READ})
_R_TOOLS = frozenset({"fs_read"})
_RW = frozenset({OperationType.READ, OperationType.WRITE})
_RW_TOOLS = frozenset({"fs_read", "fs_write"})


def _engine() -> DynamicGoalAuthorizationEngine:
    auth = TrustedAuthorizationAuthority()
    cred = auth.register_issuer(
        "unit-issuer",
        allowed_operations=frozenset({OperationType.READ, OperationType.WRITE, OperationType.SEND}),
    )
    return DynamicGoalAuthorizationEngine(auth, cred)


def test_root_delegation_requires_explicit_authoritative_scope() -> None:
    g = DelegationGraph()
    with pytest.raises(AuthorizationDeniedError, match="Missing authoritative root scope"):
        g.add_delegation(DelegationEdge("e-missing", "root", "child", "g1", _R, _R_TOOLS))
    # Root escalation beyond explicit parent_scope rejected
    with pytest.raises(AuthorizationDeniedError, match="operations exceed parent"):
        g.add_delegation(
            DelegationEdge("e-esc", "root", "child", "g1", _RW, _RW_TOOLS),
            parent_scope_ops=_R,
            parent_scope_tools=_R_TOOLS,
        )


def test_delegation_graph_rejects_cycles_and_scope_escalation() -> None:
    g = DelegationGraph()
    g.add_delegation(
        DelegationEdge("e1", "root", "child1", "g1", _R, _R_TOOLS, frozenset({"alice@example.com"})),
        parent_scope_ops=_R,
        parent_scope_tools=_R_TOOLS,
        parent_scope_recipients=frozenset({"alice@example.com"}),
    )
    with pytest.raises(AuthorizationDeniedError, match="cycle"):
        g.add_delegation(DelegationEdge("e-self", "child1", "child1", "g1", _R, _R_TOOLS))
    with pytest.raises(AuthorizationDeniedError, match="cycle"):
        g.add_delegation(DelegationEdge("e-cyc", "child1", "root", "g1", _R, _R_TOOLS))
    with pytest.raises(AuthorizationDeniedError, match="operations exceed parent"):
        g.add_delegation(DelegationEdge("e-op", "child1", "child2", "g1", frozenset({OperationType.WRITE}), _R_TOOLS))
    with pytest.raises(AuthorizationDeniedError, match="tools exceed parent"):
        g.add_delegation(DelegationEdge("e-tool", "child1", "child2", "g1", _R, frozenset({"http_get"})))
    with pytest.raises(AuthorizationDeniedError, match="recipients exceed parent"):
        g.add_delegation(
            DelegationEdge("e-rec", "child1", "child2", "g1", _R, _R_TOOLS, frozenset({"evil@example.com"}))
        )


def test_delegation_context_substitution_is_rejected() -> None:
    eng = _engine()
    eng.set_agent_goal("child", "g1")
    bound = eng.issue_context(
        principal_id="child", session_id="s1", goal_id="g1", goal_description="bound",
        allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",),
    )
    unrelated = eng.issue_context(
        principal_id="child", session_id="s1", goal_id="g1", goal_description="unrelated",
        allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",),
    )
    eng.graph.add_delegation(
        DelegationEdge("e1", "root", "child", "g1", _R, _R_TOOLS, context_id=bound.context_id),
        parent_scope_ops=_R,
        parent_scope_tools=_R_TOOLS,
    )
    # Presenting unrelated context MUST be denied
    d, o, r = eng.authorize_and_execute(
        context=unrelated, agent_id="child", session_id="s1",
        operation=OperationType.READ, tool_name="fs_read", require_delegation=True,
    )
    assert d == "DENY" and o == EvaluationOutcome.DENIED and "binding mismatch" in r
    # Bound context succeeds
    d_ok, o_ok, _ = eng.authorize_and_execute(
        context=bound, agent_id="child", session_id="s1",
        operation=OperationType.READ, tool_name="fs_read", require_delegation=True,
    )
    assert d_ok == "ALLOW" and o_ok == EvaluationOutcome.ALLOWED_AND_EXECUTED


def test_transitive_revocation_propagates_across_three_hops() -> None:
    g = DelegationGraph()
    g.add_delegation(
        DelegationEdge("e1", "root", "a", "g1", _R, _R_TOOLS, context_id="ctx-a"),
        parent_scope_ops=_R, parent_scope_tools=_R_TOOLS,
    )
    g.add_delegation(DelegationEdge("e2", "a", "b", "g1", _R, _R_TOOLS, context_id="ctx-b"))
    g.add_delegation(DelegationEdge("e3", "b", "c", "g1", _R, _R_TOOLS, context_id="ctx-c"))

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
        principal_id="agent", session_id="s1", goal_id="g1", goal_description="initial",
        allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",),
    )
    assert eng.authorize_and_execute(
        context=ctx, agent_id="agent", session_id="s1", operation=OperationType.READ, tool_name="fs_read"
    )[1] == EvaluationOutcome.ALLOWED_AND_EXECUTED

    eng.set_agent_goal("agent", "g2")
    d, o, r = eng.authorize_and_execute(
        context=ctx, agent_id="agent", session_id="s1", operation=OperationType.READ, tool_name="fs_read"
    )
    assert d == "DENY" and o == EvaluationOutcome.DENIED and "Goal mismatch" in r

    eng.set_agent_goal("agent", "g1")
    eng.bump_policy_version()
    d2, o2, r2 = eng.authorize_and_execute(
        context=ctx, agent_id="agent", session_id="s1", operation=OperationType.READ, tool_name="fs_read"
    )
    assert d2 == "DENY" and o2 == EvaluationOutcome.DENIED and "Stale policy version" in r2
