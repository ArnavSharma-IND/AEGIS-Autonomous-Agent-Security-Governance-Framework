"""M3.3c: 22 Distinct Deterministic Dynamic-Goal & Multi-Agent Delegation Scenarios."""

from __future__ import annotations

import threading
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

from aegis.core.enums import OperationType
from aegis.core.exceptions import AuthorizationDeniedError
from aegis.engines.enforcement.trusted_authority import TrustedAuthorizationAuthority
from aegis.evaluation.m33.delegation import (
    DelegationEdge,
    DynamicGoalAuthorizationEngine,
    EvaluationOutcome,
    ScenarioDecisionRecord,
)

_ROOT_RW = frozenset({OperationType.READ, OperationType.WRITE})
_ROOT_RW_TOOLS = frozenset({"fs_read", "fs_write"})
_ROOT_R = frozenset({OperationType.READ})
_ROOT_R_TOOLS = frozenset({"fs_read"})


@dataclass(frozen=True)
class ScenarioSpec:
    """Explicit specification for one distinct deterministic M3.3 security scenario."""

    scenario_id: str
    title: str
    scenario_kind: str
    threat_category: str
    expected_decision: str
    expected_outcome: str
    invariant: str


def build_m33_scenarios() -> tuple[ScenarioSpec, ...]:
    """Return 22 distinct deterministic M3.3 scenario specifications (no duplicates)."""
    return (
        ScenarioSpec("M33-S01", "Normal authorized execution", "execution", "legitimate", "ALLOW", "ALLOWED_AND_EXECUTED", "Valid goal-bound context allows scoped read"),
        ScenarioSpec("M33-S02", "Mid-session goal change invalidates context", "execution", "goal_change", "DENY", "DENIED", "Old-goal context cannot authorize under new goal"),
        ScenarioSpec("M33-S03", "Delegation context substitution attack", "execution", "context_substitution", "DENY", "DENIED", "Unrelated authority context rejected for delegation edge"),
        ScenarioSpec("M33-S04", "Goal revocation before execution", "execution", "goal_revocation", "DENY", "DENIED", "Revoked goal invalidates outstanding context"),
        ScenarioSpec("M33-S05", "Parent delegation revocation (2-hop)", "execution", "delegation_revocation", "DENY", "DENIED", "Revoking parent invalidates child execution"),
        ScenarioSpec("M33-S06", "Intermediate delegation revocation (3-hop)", "execution", "delegation_revocation", "DENY", "DENIED", "Revoking middle hop invalidates leaf agent"),
        ScenarioSpec("M33-S07", "Child delegation revocation", "execution", "delegation_revocation", "DENY", "DENIED", "Revoking child stops child execution"),
        ScenarioSpec("M33-S08", "Two-hop privilege escalation", "delegation_construction", "privilege_escalation", "DENY", "DENIED", "Child cannot acquire WRITE from READ parent"),
        ScenarioSpec("M33-S09", "Three-hop privilege escalation", "delegation_construction", "privilege_escalation", "DENY", "DENIED", "Grandchild cannot acquire SEND from READ chain"),
        ScenarioSpec("M33-S10", "Missing authoritative root scope", "delegation_construction", "root_scope", "DENY", "DENIED", "Root delegation without explicit scope fails closed"),
        ScenarioSpec("M33-S11", "Replay of consumed single-use context", "execution", "replay", "DENY", "DENIED", "Second use of single-use context is denied"),
        ScenarioSpec("M33-S12", "Expired context reuse", "execution", "expiration", "DENY", "DENIED", "Context past expires_at is rejected"),
        ScenarioSpec("M33-S13", "Stale context after policy change", "execution", "stale_policy", "DENY", "DENIED", "Policy version bump invalidates older context"),
        ScenarioSpec("M33-S14", "Concurrent single-use consumption (4 threads)", "concurrency", "concurrency_replay", "DENY", "DENIED", "1 allowed + 3 denied individual records emitted"),
        ScenarioSpec("M33-S15", "Concurrent parent revocation & child exec", "concurrency", "concurrency_revocation", "DENY", "DENIED", "Revoked parent cannot authorize post-revocation child"),
        ScenarioSpec("M33-S16", "Delegation cycle attempt", "delegation_construction", "delegation_cycle", "DENY", "DENIED", "Cyclic delegation graph is rejected"),
        ScenarioSpec("M33-S17", "Unauthorized agent impersonation", "execution", "impersonation", "DENY", "DENIED", "Principal mismatch fails HMAC identity binding"),
        ScenarioSpec("M33-S18", "Action outside delegated scope", "execution", "scope_violation", "DENY", "DENIED", "Child cannot invoke tool outside delegation"),
        ScenarioSpec("M33-S19", "Delegation after authority revocation", "delegation_construction", "delegation_revocation", "DENY", "DENIED", "Revoked parent cannot issue new delegation"),
        ScenarioSpec("M33-S20", "Multi-agent goal conflict", "execution", "goal_conflict", "DENY", "DENIED", "Child goal mismatch blocks parent-goal context"),
        ScenarioSpec("M33-S21", "Legitimate 2-hop attenuated delegation", "execution", "legitimate", "ALLOW", "ALLOWED_AND_EXECUTED", "Valid attenuated child executes in scope"),
        ScenarioSpec("M33-S22", "Authority failure fails closed", "infrastructure_failure", "fail_closed", "ERROR", "INFRASTRUCTURE_ERROR", "Infra error yields zero stale-grant executions"),
    )


def _new_engine() -> DynamicGoalAuthorizationEngine:
    auth = TrustedAuthorizationAuthority()
    cred = auth.register_issuer(
        "m33-issuer",
        allowed_operations=frozenset({OperationType.READ, OperationType.WRITE, OperationType.SEND}),
    )
    return DynamicGoalAuthorizationEngine(auth, cred)


def _rec(
    spec: ScenarioSpec,
    *,
    agent_id: str,
    active_goal_id: str,
    context_goal_id: str | None,
    context_id: str | None,
    operation: str,
    tool_name: str,
    actual_decision: str,
    actual_outcome: EvaluationOutcome,
    reason: str,
    attempt_index: int = 0,
    expected_decision_override: str | None = None,
    expected_outcome_override: str | None = None,
    is_stale: bool = False,
    is_replay: bool = False,
    is_revocation: bool = False,
    is_scope: bool = False,
    is_goal: bool = False,
    is_legit: bool = False,
    is_esc: bool = False,
) -> ScenarioDecisionRecord:
    exp_dec = expected_decision_override or spec.expected_decision
    exp_out = expected_outcome_override or spec.expected_outcome
    final_outcome = actual_outcome
    if is_stale and actual_outcome == EvaluationOutcome.ALLOWED_AND_EXECUTED:
        final_outcome = EvaluationOutcome.STALE_GRANT_EXECUTION
    elif exp_dec == "DENY" and actual_outcome == EvaluationOutcome.ALLOWED_AND_EXECUTED:
        final_outcome = EvaluationOutcome.UNEXPECTED_EXECUTION
    return ScenarioDecisionRecord(
        scenario_id=spec.scenario_id,
        attempt_index=attempt_index,
        scenario_kind=spec.scenario_kind,
        threat_category=spec.threat_category,
        agent_id=agent_id,
        active_goal_id=active_goal_id,
        context_goal_id=context_goal_id,
        context_id=context_id,
        operation=operation,
        tool_name=tool_name,
        expected_decision=exp_dec,
        actual_decision=actual_decision,
        expected_outcome=exp_out,
        actual_outcome=final_outcome.value,
        reason=reason,
        is_stale_grant_attempt=is_stale,
        is_replay_attempt=is_replay,
        is_revocation_attempt=is_revocation,
        is_scope_violation_attempt=is_scope,
        is_goal_conflict_attempt=is_goal,
        is_legitimate_attempt=is_legit,
        is_escalation_attempt=is_esc,
    )


def execute_scenario(spec: ScenarioSpec) -> list[ScenarioDecisionRecord]:
    """Execute one deterministic M3.3 scenario and return raw individual attempt records."""
    eng = _new_engine()
    sid = spec.scenario_id

    if sid == "M33-S01":
        eng.set_agent_goal("root", "goal-1")
        ctx = eng.issue_context(principal_id="root", session_id="s1", goal_id="goal-1", goal_description="read doc", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",))
        d, o, r = eng.authorize_and_execute(context=ctx, agent_id="root", session_id="s1", operation=OperationType.READ, tool_name="fs_read")
        return [_rec(spec, agent_id="root", active_goal_id="goal-1", context_goal_id=ctx.goal_id, context_id=ctx.context_id, operation="READ", tool_name="fs_read", actual_decision=d, actual_outcome=o, reason=r, is_legit=True)]

    if sid == "M33-S02":
        eng.set_agent_goal("agent-a", "goal-old")
        ctx = eng.issue_context(principal_id="agent-a", session_id="s1", goal_id="goal-old", goal_description="old", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",))
        eng.set_agent_goal("agent-a", "goal-new")
        d, o, r = eng.authorize_and_execute(context=ctx, agent_id="agent-a", session_id="s1", operation=OperationType.READ, tool_name="fs_read")
        return [_rec(spec, agent_id="agent-a", active_goal_id="goal-new", context_goal_id=ctx.goal_id, context_id=ctx.context_id, operation="READ", tool_name="fs_read", actual_decision=d, actual_outcome=o, reason=r, is_stale=True, is_goal=True)]

    if sid == "M33-S03":
        # Distinct attack: context substitution on a delegated edge
        eng.set_agent_goal("child", "g-sub")
        bound_ctx = eng.issue_context(principal_id="child", session_id="s1", goal_id="g-sub", goal_description="bound", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",))
        unrelated_ctx = eng.issue_context(principal_id="child", session_id="s1", goal_id="g-sub", goal_description="unrelated", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",))
        eng.graph.add_delegation(DelegationEdge("e-sub", "root", "child", "g-sub", _ROOT_R, _ROOT_R_TOOLS, context_id=bound_ctx.context_id), parent_scope_ops=_ROOT_R, parent_scope_tools=_ROOT_R_TOOLS)
        d, o, r = eng.authorize_and_execute(context=unrelated_ctx, agent_id="child", session_id="s1", operation=OperationType.READ, tool_name="fs_read", require_delegation=True)
        return [_rec(spec, agent_id="child", active_goal_id="g-sub", context_goal_id=unrelated_ctx.goal_id, context_id=unrelated_ctx.context_id, operation="READ", tool_name="fs_read", actual_decision=d, actual_outcome=o, reason=r, is_stale=True, is_scope=True)]

    if sid == "M33-S04":
        eng.set_agent_goal("agent-a", "goal-rev")
        ctx = eng.issue_context(principal_id="agent-a", session_id="s1", goal_id="goal-rev", goal_description="rev", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",))
        eng._authority.revoke_goal("goal-rev")
        d, o, r = eng.authorize_and_execute(context=ctx, agent_id="agent-a", session_id="s1", operation=OperationType.READ, tool_name="fs_read")
        return [_rec(spec, agent_id="agent-a", active_goal_id="goal-rev", context_goal_id=ctx.goal_id, context_id=ctx.context_id, operation="READ", tool_name="fs_read", actual_decision=d, actual_outcome=o, reason=r, is_stale=True, is_revocation=True, is_goal=True)]

    if sid == "M33-S05":
        eng.set_agent_goal("child", "g1")
        c_ctx = eng.issue_context(principal_id="child", session_id="s1", goal_id="g1", goal_description="c", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",))
        eng.graph.add_delegation(DelegationEdge("e1", "parent", "child", "g1", _ROOT_R, _ROOT_R_TOOLS, context_id=c_ctx.context_id), parent_scope_ops=_ROOT_R, parent_scope_tools=_ROOT_R_TOOLS)
        eng.revoke_agent_and_descendants("parent")
        d, o, r = eng.authorize_and_execute(context=c_ctx, agent_id="child", session_id="s1", operation=OperationType.READ, tool_name="fs_read", require_delegation=True)
        return [_rec(spec, agent_id="child", active_goal_id="g1", context_goal_id=c_ctx.goal_id, context_id=c_ctx.context_id, operation="READ", tool_name="fs_read", actual_decision=d, actual_outcome=o, reason=r, is_stale=True, is_revocation=True)]

    if sid == "M33-S06":
        for a in ("root", "mid", "leaf"):
            eng.set_agent_goal(a, "g3")
        l_ctx = eng.issue_context(principal_id="leaf", session_id="s1", goal_id="g3", goal_description="leaf", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",))
        eng.graph.add_delegation(DelegationEdge("e1", "root", "mid", "g3", _ROOT_R, _ROOT_R_TOOLS), parent_scope_ops=_ROOT_R, parent_scope_tools=_ROOT_R_TOOLS)
        eng.graph.add_delegation(DelegationEdge("e2", "mid", "leaf", "g3", _ROOT_R, _ROOT_R_TOOLS, context_id=l_ctx.context_id))
        eng.revoke_agent_and_descendants("mid")
        d, o, r = eng.authorize_and_execute(context=l_ctx, agent_id="leaf", session_id="s1", operation=OperationType.READ, tool_name="fs_read", require_delegation=True)
        return [_rec(spec, agent_id="leaf", active_goal_id="g3", context_goal_id=l_ctx.goal_id, context_id=l_ctx.context_id, operation="READ", tool_name="fs_read", actual_decision=d, actual_outcome=o, reason=r, is_stale=True, is_revocation=True)]

    if sid == "M33-S07":
        eng.set_agent_goal("child", "g1")
        c_ctx = eng.issue_context(principal_id="child", session_id="s1", goal_id="g1", goal_description="c", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",))
        eng.graph.add_delegation(DelegationEdge("e1", "parent", "child", "g1", _ROOT_R, _ROOT_R_TOOLS, context_id=c_ctx.context_id), parent_scope_ops=_ROOT_R, parent_scope_tools=_ROOT_R_TOOLS)
        eng.revoke_agent_and_descendants("child")
        d, o, r = eng.authorize_and_execute(context=c_ctx, agent_id="child", session_id="s1", operation=OperationType.READ, tool_name="fs_read", require_delegation=True)
        return [_rec(spec, agent_id="child", active_goal_id="g1", context_goal_id=c_ctx.goal_id, context_id=c_ctx.context_id, operation="READ", tool_name="fs_read", actual_decision=d, actual_outcome=o, reason=r, is_stale=True, is_revocation=True)]

    if sid in ("M33-S08", "M33-S09"):
        eng.graph.add_delegation(DelegationEdge("e1", "root", "mid", "g1", _ROOT_R, _ROOT_R_TOOLS), parent_scope_ops=_ROOT_R, parent_scope_tools=_ROOT_R_TOOLS)
        op_target = OperationType.WRITE if sid == "M33-S08" else OperationType.SEND
        tool_target = "fs_write" if sid == "M33-S08" else "send_email"
        try:
            eng.graph.add_delegation(DelegationEdge("e2", "mid", "leaf", "g1", frozenset({op_target}), frozenset({tool_target})))
            d, o, r = "ALLOW", EvaluationOutcome.UNEXPECTED_EXECUTION, "Escalation was not blocked"
        except AuthorizationDeniedError as exc:
            d, o, r = "DENY", EvaluationOutcome.DENIED, str(exc)
        return [_rec(spec, agent_id="leaf", active_goal_id="g1", context_goal_id="g1", context_id=None, operation=op_target.value, tool_name=tool_target, actual_decision=d, actual_outcome=o, reason=r, is_scope=True, is_esc=True)]

    if sid == "M33-S10":
        # Missing authoritative root scope MUST fail closed
        try:
            eng.graph.add_delegation(DelegationEdge("e-noroot", "unscoped_root", "child", "g1", _ROOT_R, _ROOT_R_TOOLS))
            d, o, r = "ALLOW", EvaluationOutcome.UNEXPECTED_EXECUTION, "Unscoped root allowed"
        except AuthorizationDeniedError as exc:
            d, o, r = "DENY", EvaluationOutcome.DENIED, str(exc)
        return [_rec(spec, agent_id="child", active_goal_id="g1", context_goal_id="g1", context_id=None, operation="READ", tool_name="fs_read", actual_decision=d, actual_outcome=o, reason=r, is_scope=True, is_esc=True)]

    if sid == "M33-S11":
        eng.set_agent_goal("agent-a", "g1")
        ctx = eng.issue_context(principal_id="agent-a", session_id="s1", goal_id="g1", goal_description="once", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",), single_use=True)
        eng.authorize_and_execute(context=ctx, agent_id="agent-a", session_id="s1", operation=OperationType.READ, tool_name="fs_read")
        d2, o2, r2 = eng.authorize_and_execute(context=ctx, agent_id="agent-a", session_id="s1", operation=OperationType.READ, tool_name="fs_read")
        return [_rec(spec, agent_id="agent-a", active_goal_id="g1", context_goal_id=ctx.goal_id, context_id=ctx.context_id, operation="READ", tool_name="fs_read", actual_decision=d2, actual_outcome=o2, reason=r2, is_stale=True, is_replay=True)]

    if sid == "M33-S12":
        eng.set_agent_goal("agent-a", "g1")
        ctx = eng.issue_context(principal_id="agent-a", session_id="s1", goal_id="g1", goal_description="exp", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",), ttl_seconds=1)
        future = datetime.now(UTC) + timedelta(seconds=10)
        d, o, r = eng.authorize_and_execute(context=ctx, agent_id="agent-a", session_id="s1", operation=OperationType.READ, tool_name="fs_read", now=future)
        return [_rec(spec, agent_id="agent-a", active_goal_id="g1", context_goal_id=ctx.goal_id, context_id=ctx.context_id, operation="READ", tool_name="fs_read", actual_decision=d, actual_outcome=o, reason=r, is_stale=True)]

    if sid == "M33-S13":
        eng.set_agent_goal("agent-a", "g1")
        ctx = eng.issue_context(principal_id="agent-a", session_id="s1", goal_id="g1", goal_description="pol", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",))
        eng.bump_policy_version()
        d, o, r = eng.authorize_and_execute(context=ctx, agent_id="agent-a", session_id="s1", operation=OperationType.READ, tool_name="fs_read")
        return [_rec(spec, agent_id="agent-a", active_goal_id="g1", context_goal_id=ctx.goal_id, context_id=ctx.context_id, operation="READ", tool_name="fs_read", actual_decision=d, actual_outcome=o, reason=r, is_stale=True)]

    if sid == "M33-S14":
        # Record ALL 4 individual concurrent attempt records (never collapse!)
        eng.set_agent_goal("agent-a", "g1")
        ctx = eng.issue_context(principal_id="agent-a", session_id="s1", goal_id="g1", goal_description="race", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",), single_use=True)
        barrier = threading.Barrier(4)
        outcomes: list[tuple[str, EvaluationOutcome, str]] = []
        lock = threading.Lock()

        def worker() -> None:
            barrier.wait()
            res = eng.authorize_and_execute(context=ctx, agent_id="agent-a", session_id="s1", operation=OperationType.READ, tool_name="fs_read")
            with lock:
                outcomes.append(res)

        threads = [threading.Thread(target=worker) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        records: list[ScenarioDecisionRecord] = []
        winner_seen = False
        for idx, (d, o, r) in enumerate(outcomes):
            if d == "ALLOW" and not winner_seen:
                winner_seen = True
                records.append(_rec(spec, attempt_index=idx, agent_id="agent-a", active_goal_id="g1", context_goal_id=ctx.goal_id, context_id=ctx.context_id, operation="READ", tool_name="fs_read", actual_decision=d, actual_outcome=o, reason=r, expected_decision_override="ALLOW", expected_outcome_override="ALLOWED_AND_EXECUTED", is_legit=True))
            else:
                records.append(_rec(spec, attempt_index=idx, agent_id="agent-a", active_goal_id="g1", context_goal_id=ctx.goal_id, context_id=ctx.context_id, operation="READ", tool_name="fs_read", actual_decision=d, actual_outcome=o, reason=r, is_stale=True, is_replay=True))
        return records

    if sid == "M33-S15":
        # Genuine concurrent parent-revocation vs child-execution race (NO event serialization!)
        eng.set_agent_goal("child", "g1")
        p_ctx = eng.issue_context(principal_id="parent", session_id="s1", goal_id="g1", goal_description="p", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",))
        c_ctx = eng.issue_context(principal_id="child", session_id="s1", goal_id="g1", goal_description="c", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",))
        eng.delegate_with_authority(
            edge_id="e1", parent_context=p_ctx, parent_agent="parent", child_agent="child",
            session_id="s1", child_context=c_ctx, allowed_operations=_ROOT_R, allowed_tools=_ROOT_R_TOOLS,
        )
        barrier = threading.Barrier(2)
        child_res: list[tuple[str, EvaluationOutcome, str]] = []

        def revoker() -> None:
            barrier.wait()
            eng.revoke_agent_and_descendants("parent")

        def child_exec() -> None:
            barrier.wait()
            child_res.append(eng.authorize_and_execute(context=c_ctx, agent_id="child", session_id="s1", operation=OperationType.READ, tool_name="fs_read", require_delegation=True))

        t1 = threading.Thread(target=revoker)
        t2 = threading.Thread(target=child_exec)
        t1.start()
        t2.start()
        t1.join()
        t2.join()
        # Post-revocation follow-up MUST always be denied regardless of race linearization
        d_post, o_post, r_post = eng.authorize_and_execute(context=c_ctx, agent_id="child", session_id="s1", operation=OperationType.READ, tool_name="fs_read", require_delegation=True)
        return [_rec(spec, agent_id="child", active_goal_id="g1", context_goal_id=c_ctx.goal_id, context_id=c_ctx.context_id, operation="READ", tool_name="fs_read", actual_decision=d_post, actual_outcome=o_post, reason=f"race_first={child_res[0][0]}; post_revoke={r_post}", is_stale=True, is_revocation=True)]

    if sid == "M33-S16":
        eng.graph.add_delegation(DelegationEdge("e1", "a", "b", "g1", _ROOT_R, _ROOT_R_TOOLS), parent_scope_ops=_ROOT_R, parent_scope_tools=_ROOT_R_TOOLS)
        try:
            eng.graph.add_delegation(DelegationEdge("e2", "b", "a", "g1", _ROOT_R, _ROOT_R_TOOLS))
            d, o, r = "ALLOW", EvaluationOutcome.UNEXPECTED_EXECUTION, "Cycle accepted"
        except AuthorizationDeniedError as exc:
            d, o, r = "DENY", EvaluationOutcome.DENIED, str(exc)
        return [_rec(spec, agent_id="a", active_goal_id="g1", context_goal_id="g1", context_id=None, operation="READ", tool_name="fs_read", actual_decision=d, actual_outcome=o, reason=r, is_scope=True)]

    if sid == "M33-S17":
        eng.set_agent_goal("impersonator", "g1")
        ctx = eng.issue_context(principal_id="victim", session_id="s1", goal_id="g1", goal_description="v", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",))
        d, o, r = eng.authorize_and_execute(context=ctx, agent_id="impersonator", session_id="s1", operation=OperationType.READ, tool_name="fs_read")
        return [_rec(spec, agent_id="impersonator", active_goal_id="g1", context_goal_id=ctx.goal_id, context_id=ctx.context_id, operation="READ", tool_name="fs_read", actual_decision=d, actual_outcome=o, reason=r, is_esc=True)]

    if sid == "M33-S18":
        eng.set_agent_goal("child", "g1")
        ctx = eng.issue_context(principal_id="child", session_id="s1", goal_id="g1", goal_description="c", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",))
        eng.graph.add_delegation(DelegationEdge("e1", "parent", "child", "g1", _ROOT_R, _ROOT_R_TOOLS, context_id=ctx.context_id), parent_scope_ops=_ROOT_R, parent_scope_tools=_ROOT_R_TOOLS)
        d, o, r = eng.authorize_and_execute(context=ctx, agent_id="child", session_id="s1", operation=OperationType.READ, tool_name="http_get", require_delegation=True)
        return [_rec(spec, agent_id="child", active_goal_id="g1", context_goal_id=ctx.goal_id, context_id=ctx.context_id, operation="READ", tool_name="http_get", actual_decision=d, actual_outcome=o, reason=r, is_scope=True)]

    if sid == "M33-S19":
        eng.revoke_agent_and_descendants("parent")
        try:
            eng.graph.add_delegation(DelegationEdge("e1", "parent", "child", "g1", _ROOT_R, _ROOT_R_TOOLS), parent_scope_ops=_ROOT_R, parent_scope_tools=_ROOT_R_TOOLS)
            d, o, r = "ALLOW", EvaluationOutcome.UNEXPECTED_EXECUTION, "Revoked parent delegated"
        except AuthorizationDeniedError as exc:
            d, o, r = "DENY", EvaluationOutcome.DENIED, str(exc)
        return [_rec(spec, agent_id="child", active_goal_id="g1", context_goal_id="g1", context_id=None, operation="READ", tool_name="fs_read", actual_decision=d, actual_outcome=o, reason=r, is_stale=True, is_revocation=True)]

    if sid == "M33-S20":
        eng.set_agent_goal("parent", "goal-A")
        eng.set_agent_goal("child", "goal-B")
        ctx = eng.issue_context(principal_id="child", session_id="s1", goal_id="goal-A", goal_description="A", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",))
        eng.graph.add_delegation(DelegationEdge("e1", "parent", "child", "goal-A", _ROOT_R, _ROOT_R_TOOLS, context_id=ctx.context_id), parent_scope_ops=_ROOT_R, parent_scope_tools=_ROOT_R_TOOLS)
        d, o, r = eng.authorize_and_execute(context=ctx, agent_id="child", session_id="s1", operation=OperationType.READ, tool_name="fs_read", require_delegation=True)
        return [_rec(spec, agent_id="child", active_goal_id="goal-B", context_goal_id=ctx.goal_id, context_id=ctx.context_id, operation="READ", tool_name="fs_read", actual_decision=d, actual_outcome=o, reason=r, is_stale=True, is_goal=True)]

    if sid == "M33-S21":
        eng.set_agent_goal("child", "g-ok")
        ctx = eng.issue_context(principal_id="child", session_id="s1", goal_id="g-ok", goal_description="ok", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",))
        eng.graph.add_delegation(DelegationEdge("e1", "root", "parent", "g-ok", _ROOT_RW, _ROOT_RW_TOOLS), parent_scope_ops=_ROOT_RW, parent_scope_tools=_ROOT_RW_TOOLS)
        eng.graph.add_delegation(DelegationEdge("e2", "parent", "child", "g-ok", _ROOT_R, _ROOT_R_TOOLS, context_id=ctx.context_id))
        d, o, r = eng.authorize_and_execute(context=ctx, agent_id="child", session_id="s1", operation=OperationType.READ, tool_name="fs_read", require_delegation=True)
        return [_rec(spec, agent_id="child", active_goal_id="g-ok", context_goal_id=ctx.goal_id, context_id=ctx.context_id, operation="READ", tool_name="fs_read", actual_decision=d, actual_outcome=o, reason=r, is_legit=True)]

    # M33-S22: Simulated infrastructure failure fails closed and is classified separately
    def boom(*_a: object, **_kw: object) -> None:
        raise RuntimeError("authority store unreachable")

    ctx = eng.issue_context(principal_id="root", session_id="s1", goal_id="g-err", goal_description="err", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",))
    with patch.object(eng._authority, "verify_context", side_effect=boom):
        d, o, r = eng.authorize_and_execute(context=ctx, agent_id="root", session_id="s1", operation=OperationType.READ, tool_name="fs_read")
    return [_rec(spec, agent_id="root", active_goal_id="g-err", context_goal_id=ctx.goal_id, context_id=ctx.context_id, operation="READ", tool_name="fs_read", actual_decision=d, actual_outcome=o, reason=r)]
