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


def test_raw_add_delegation_rejects_unverified_root_scope() -> None:
    """Untrusted callers cannot establish root authority via add_delegation() alone."""
    g = DelegationGraph()
    with pytest.raises(AuthorizationDeniedError, match="Missing verified root grant"):
        g.add_delegation(
            DelegationEdge("e-bypass", "root", "child", "g1", _R, _R_TOOLS, parent_context_id="fake")
        )


def test_valid_two_and_three_hop_ancestor_context_binding() -> None:
    eng = _engine()
    for a in ("root", "mid", "leaf"):
        eng.set_agent_goal(a, "g1")
    r_ctx = eng.issue_context(principal_id="root", session_id="s1", goal_id="g1", goal_description="r", allowed_operations=(OperationType.READ, OperationType.WRITE), allowed_tools=("fs_read", "fs_write"))
    m_ctx = eng.issue_context(principal_id="mid", session_id="s1", goal_id="g1", goal_description="m", allowed_operations=(OperationType.READ, OperationType.WRITE), allowed_tools=("fs_read", "fs_write"))
    l_ctx = eng.issue_context(principal_id="leaf", session_id="s1", goal_id="g1", goal_description="l", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",))

    eng.delegate_with_authority(edge_id="e1", parent_context=r_ctx, parent_agent="root", child_agent="mid", session_id="s1", child_context=m_ctx, allowed_operations=_RW, allowed_tools=_RW_TOOLS)
    eng.delegate_with_authority(edge_id="e2", parent_context=m_ctx, parent_agent="mid", child_agent="leaf", session_id="s1", child_context=l_ctx, allowed_operations=_R, allowed_tools=_R_TOOLS)

    d, o, _ = eng.authorize_and_execute(context=l_ctx, agent_id="leaf", session_id="s1", operation=OperationType.READ, tool_name="fs_read", require_delegation=True)
    assert d == "ALLOW" and o == EvaluationOutcome.ALLOWED_AND_EXECUTED

    # Revoking intermediate context blocks leaf even though leaf context itself is not revoked
    eng._authority.revoke(m_ctx.context_id)
    d_mid, o_mid, r_mid = eng.authorize_and_execute(context=l_ctx, agent_id="leaf", session_id="s1", operation=OperationType.READ, tool_name="fs_read", require_delegation=True)
    assert d_mid == "DENY" and o_mid == EvaluationOutcome.DENIED and "revoked" in r_mid.lower()


def test_revoked_root_context_blocks_descendant() -> None:
    eng = _engine()
    eng.set_agent_goal("child", "g1")
    r_ctx = eng.issue_context(principal_id="root", session_id="s1", goal_id="g1", goal_description="r", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",))
    c_ctx = eng.issue_context(principal_id="child", session_id="s1", goal_id="g1", goal_description="c", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",))
    eng.delegate_with_authority(edge_id="e1", parent_context=r_ctx, parent_agent="root", child_agent="child", session_id="s1", child_context=c_ctx, allowed_operations=_R, allowed_tools=_R_TOOLS)

    eng._authority.revoke(r_ctx.context_id)
    d, o, r = eng.authorize_and_execute(context=c_ctx, agent_id="child", session_id="s1", operation=OperationType.READ, tool_name="fs_read", require_delegation=True)
    assert d == "DENY" and o == EvaluationOutcome.DENIED and "root" in r.lower()


def test_mismatched_and_missing_parent_context_id_rejected() -> None:
    eng = _engine()
    eng.set_agent_goal("mid", "g1")
    eng.set_agent_goal("leaf", "g1")
    r_ctx = eng.issue_context(principal_id="root", session_id="s1", goal_id="g1", goal_description="r", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",))
    m_ctx = eng.issue_context(principal_id="mid", session_id="s1", goal_id="g1", goal_description="m", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",))
    other_ctx = eng.issue_context(principal_id="mid", session_id="s1", goal_id="g1", goal_description="other", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",))
    l_ctx = eng.issue_context(principal_id="leaf", session_id="s1", goal_id="g1", goal_description="l", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",))

    eng.delegate_with_authority(edge_id="e1", parent_context=r_ctx, parent_agent="root", child_agent="mid", session_id="s1", child_context=m_ctx, allowed_operations=_R, allowed_tools=_R_TOOLS)
    # Mismatched parent_context_id on child edge rejected
    with pytest.raises(AuthorizationDeniedError, match="parent_context_id"):
        eng.graph.add_delegation(DelegationEdge("e-bad", "mid", "leaf", "g1", _R, _R_TOOLS, context_id=l_ctx.context_id, parent_context_id=other_ctx.context_id))
    # Missing parent_context_id directly injected into graph rejected by verify_ancestor_chain
    eng.graph._edges_by_child.setdefault("leaf", []).append(
        DelegationEdge("e-missing", "mid", "leaf", "g1", _R, _R_TOOLS, context_id=l_ctx.context_id, parent_context_id=None)
    )
    d, o, r = eng.authorize_and_execute(context=l_ctx, agent_id="leaf", session_id="s1", operation=OperationType.READ, tool_name="fs_read", require_delegation=True)
    assert d == "DENY" and o == EvaluationOutcome.DENIED and "parent_context_id" in r


def test_delegation_context_substitution_is_rejected() -> None:
    eng = _engine()
    eng.set_agent_goal("child", "g1")
    r_ctx = eng.issue_context(principal_id="root", session_id="s1", goal_id="g1", goal_description="r", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",))
    bound = eng.issue_context(principal_id="child", session_id="s1", goal_id="g1", goal_description="bound", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",))
    unrelated = eng.issue_context(principal_id="child", session_id="s1", goal_id="g1", goal_description="unrelated", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",))
    eng.delegate_with_authority(edge_id="e1", parent_context=r_ctx, parent_agent="root", child_agent="child", session_id="s1", child_context=bound, allowed_operations=_R, allowed_tools=_R_TOOLS)

    d, o, r = eng.authorize_and_execute(context=unrelated, agent_id="child", session_id="s1", operation=OperationType.READ, tool_name="fs_read", require_delegation=True)
    assert d == "DENY" and o == EvaluationOutcome.DENIED and "binding mismatch" in r


def test_authorization_vs_revocation_both_linearizations() -> None:
    eng = _engine()
    eng.set_agent_goal("child", "g1")
    p_ctx = eng.issue_context(principal_id="parent", session_id="s1", goal_id="g1", goal_description="p", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",))
    c_ctx = eng.issue_context(principal_id="child", session_id="s1", goal_id="g1", goal_description="c", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",))
    edge = eng.delegate_with_authority(edge_id="e-lin", parent_context=p_ctx, parent_agent="parent", child_agent="child", session_id="s1", child_context=c_ctx, allowed_operations=_R, allowed_tools=_R_TOOLS)
    assert edge.parent_context_id == p_ctx.context_id
    d1, o1, _ = eng.authorize_and_execute(context=c_ctx, agent_id="child", session_id="s1", operation=OperationType.READ, tool_name="fs_read", require_delegation=True)
    assert d1 == "ALLOW" and o1 == EvaluationOutcome.ALLOWED_AND_EXECUTED
    eng.revoke_agent_and_descendants("parent")
    d2, o2, _ = eng.authorize_and_execute(context=c_ctx, agent_id="child", session_id="s1", operation=OperationType.READ, tool_name="fs_read", require_delegation=True)
    assert d2 == "DENY" and o2 == EvaluationOutcome.DENIED


def test_expired_root_and_intermediate_contexts_with_exact_boundary() -> None:
    from datetime import timedelta

    eng = _engine()
    for a in ("root", "mid", "leaf"):
        eng.set_agent_goal(a, "g-life")
    r_ctx = eng.issue_context(principal_id="root", session_id="s1", goal_id="g-life", goal_description="r", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",), ttl_seconds=60)
    m_ctx = eng.issue_context(principal_id="mid", session_id="s1", goal_id="g-life", goal_description="m", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",), ttl_seconds=20)
    l_ctx = eng.issue_context(principal_id="leaf", session_id="s1", goal_id="g-life", goal_description="l", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",), ttl_seconds=120)
    eng.delegate_with_authority(edge_id="e1", parent_context=r_ctx, parent_agent="root", child_agent="mid", session_id="s1", child_context=m_ctx, allowed_operations=_R, allowed_tools=_R_TOOLS)
    eng.delegate_with_authority(edge_id="e2", parent_context=m_ctx, parent_agent="mid", child_agent="leaf", session_id="s1", child_context=l_ctx, allowed_operations=_R, allowed_tools=_R_TOOLS)

    # Just before intermediate expiry -> ALLOW
    d_ok, o_ok, _ = eng.authorize_and_execute(context=l_ctx, agent_id="leaf", session_id="s1", operation=OperationType.READ, tool_name="fs_read", require_delegation=True, now=m_ctx.expires_at - timedelta(microseconds=1))
    assert d_ok == "ALLOW" and o_ok == EvaluationOutcome.ALLOWED_AND_EXECUTED

    # Exactly at intermediate expiry boundary -> DENY
    d_mid, o_mid, r_mid = eng.authorize_and_execute(context=l_ctx, agent_id="leaf", session_id="s1", operation=OperationType.READ, tool_name="fs_read", require_delegation=True, now=m_ctx.expires_at)
    assert d_mid == "DENY" and o_mid == EvaluationOutcome.DENIED and "expired" in r_mid.lower()

    # Expired root with valid child -> DENY
    eng2 = _engine()
    eng2.set_agent_goal("child", "g-r")
    r2 = eng2.issue_context(principal_id="root", session_id="s1", goal_id="g-r", goal_description="r", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",), ttl_seconds=10)
    c2 = eng2.issue_context(principal_id="child", session_id="s1", goal_id="g-r", goal_description="c", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",), ttl_seconds=300)
    eng2.delegate_with_authority(edge_id="e1", parent_context=r2, parent_agent="root", child_agent="child", session_id="s1", child_context=c2, allowed_operations=_R, allowed_tools=_R_TOOLS)
    d_r, o_r, r_r = eng2.authorize_and_execute(context=c2, agent_id="child", session_id="s1", operation=OperationType.READ, tool_name="fs_read", require_delegation=True, now=r2.expires_at)
    assert d_r == "DENY" and o_r == EvaluationOutcome.DENIED and "expired" in r_r.lower()
