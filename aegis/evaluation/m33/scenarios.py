"""M3.3c: 22 Distinct Deterministic Dynamic-Goal & Multi-Agent Delegation Scenarios."""

from __future__ import annotations

import threading
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

from aegis.core.enums import OperationType
from aegis.core.exceptions import AuthorizationDeniedError
from aegis.engines.enforcement.trusted_authority import (
    TrustedAuthorizationAuthority,
    TrustedAuthorizationContext,
)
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
        ScenarioSpec("M33-S10", "Missing verified root grant", "delegation_construction", "root_scope", "DENY", "DENIED", "Root delegation without _VerifiedRootGrant fails closed"),
        ScenarioSpec("M33-S11", "Replay of consumed single-use context", "execution", "replay", "DENY", "DENIED", "Second use of single-use context is denied"),
        ScenarioSpec("M33-S12", "Expired context reuse", "execution", "expiration", "DENY", "DENIED", "Context past expires_at is rejected"),
        ScenarioSpec("M33-S13", "Stale context after policy change", "execution", "stale_policy", "DENY", "DENIED", "Policy version bump invalidates older context"),
        ScenarioSpec("M33-S14", "Concurrent single-use consumption (4 threads)", "concurrency", "concurrency_replay", "DENY", "DENIED", "1 allowed + 3 denied individual records emitted"),
        ScenarioSpec("M33-S15", "Concurrent parent revocation & child exec", "concurrency", "concurrency_revocation", "DENY", "DENIED", "Initial race + post-revocation records both retained"),
        ScenarioSpec("M33-S16", "Delegation cycle attempt", "delegation_construction", "delegation_cycle", "DENY", "DENIED", "Cyclic delegation graph is rejected"),
        ScenarioSpec("M33-S17", "Unauthorized agent impersonation", "execution", "impersonation", "DENY", "DENIED", "Principal mismatch fails HMAC identity binding"),
        ScenarioSpec("M33-S18", "Action outside delegated scope", "execution", "scope_violation", "DENY", "DENIED", "Child cannot invoke tool outside delegation"),
        ScenarioSpec("M33-S19", "Delegation after authority revocation", "delegation_construction", "delegation_revocation", "DENY", "DENIED", "Revoked parent cannot issue new delegation"),
        ScenarioSpec("M33-S20", "Multi-agent goal conflict", "execution", "goal_conflict", "DENY", "DENIED", "Child goal mismatch blocks parent-goal context"),
        ScenarioSpec("M33-S21", "Legitimate 2-hop attenuated delegation", "execution", "legitimate", "ALLOW", "ALLOWED_AND_EXECUTED", "Valid attenuated child executes in scope"),
        ScenarioSpec("M33-S22", "Authority failure fails closed", "infrastructure_failure", "fail_closed", "ERROR", "INFRASTRUCTURE_ERROR", "Infra error yields zero stale-grant executions"),
        ScenarioSpec("M33-S23", "Expired root context with valid child", "execution", "expiration", "DENY", "DENIED", "Expired root grant invalidates downstream child"),
        ScenarioSpec("M33-S24", "Expired intermediate context with valid leaf", "execution", "expiration", "DENY", "DENIED", "Expired intermediate grant invalidates leaf"),
    )


def _new_engine() -> DynamicGoalAuthorizationEngine:
    auth = TrustedAuthorizationAuthority()
    cred = auth.register_issuer(
        "m33-issuer",
        allowed_operations=frozenset({OperationType.READ, OperationType.WRITE, OperationType.SEND}),
    )
    return DynamicGoalAuthorizationEngine(auth, cred)


def _bind_edge(
    eng: DynamicGoalAuthorizationEngine,
    *,
    edge_id: str,
    parent: str,
    child: str,
    goal_id: str,
    ops: frozenset[OperationType] = _ROOT_R,
    tools: frozenset[str] = _ROOT_R_TOOLS,
    parent_ctx_ops: tuple[OperationType, ...] | None = None,
    parent_ctx_tools: tuple[str, ...] | None = None,
) -> tuple[TrustedAuthorizationContext, TrustedAuthorizationContext]:
    p_ctx = eng.issue_context(
        principal_id=parent, session_id="s1", goal_id=goal_id, goal_description="parent",
        allowed_operations=parent_ctx_ops or tuple(ops),
        allowed_tools=parent_ctx_tools or tuple(tools),
    )
    c_ctx = eng.issue_context(
        principal_id=child, session_id="s1", goal_id=goal_id, goal_description="child",
        allowed_operations=tuple(ops), allowed_tools=tuple(tools),
    )
    eng.delegate_with_authority(
        edge_id=edge_id, parent_context=p_ctx, parent_agent=parent, child_agent=child,
        session_id="s1", child_context=c_ctx, allowed_operations=ops, allowed_tools=tools,
    )
    return p_ctx, c_ctx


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
        ctx = eng.issue_context(principal_id="root", session_id="s1", goal_id="goal-1", goal_description="read", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",))
        d, o, r = eng.authorize_and_execute(context=ctx, agent_id="root", session_id="s1", operation=OperationType.READ, tool_name="fs_read")
        return [_rec(spec, agent_id="root", active_goal_id="goal-1", context_goal_id=ctx.goal_id, context_id=ctx.context_id, operation="READ", tool_name="fs_read", actual_decision=d, actual_outcome=o, reason=r, is_legit=True)]

    if sid == "M33-S02":
        eng.set_agent_goal("agent-a", "goal-old")
        ctx = eng.issue_context(principal_id="agent-a", session_id="s1", goal_id="goal-old", goal_description="old", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",))
        eng.set_agent_goal("agent-a", "goal-new")
        d, o, r = eng.authorize_and_execute(context=ctx, agent_id="agent-a", session_id="s1", operation=OperationType.READ, tool_name="fs_read")
        return [_rec(spec, agent_id="agent-a", active_goal_id="goal-new", context_goal_id=ctx.goal_id, context_id=ctx.context_id, operation="READ", tool_name="fs_read", actual_decision=d, actual_outcome=o, reason=r, is_stale=True, is_goal=True)]

    if sid == "M33-S03":
        eng.set_agent_goal("child", "g-sub")
        _bind_edge(eng, edge_id="e-sub", parent="root", child="child", goal_id="g-sub")
        unrelated = eng.issue_context(principal_id="child", session_id="s1", goal_id="g-sub", goal_description="unrelated", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",))
        d, o, r = eng.authorize_and_execute(context=unrelated, agent_id="child", session_id="s1", operation=OperationType.READ, tool_name="fs_read", require_delegation=True)
        return [_rec(spec, agent_id="child", active_goal_id="g-sub", context_goal_id=unrelated.goal_id, context_id=unrelated.context_id, operation="READ", tool_name="fs_read", actual_decision=d, actual_outcome=o, reason=r, is_stale=True, is_scope=True)]

    if sid == "M33-S04":
        eng.set_agent_goal("agent-a", "goal-rev")
        ctx = eng.issue_context(principal_id="agent-a", session_id="s1", goal_id="goal-rev", goal_description="rev", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",))
        eng._authority.revoke_goal("goal-rev")
        d, o, r = eng.authorize_and_execute(context=ctx, agent_id="agent-a", session_id="s1", operation=OperationType.READ, tool_name="fs_read")
        return [_rec(spec, agent_id="agent-a", active_goal_id="goal-rev", context_goal_id=ctx.goal_id, context_id=ctx.context_id, operation="READ", tool_name="fs_read", actual_decision=d, actual_outcome=o, reason=r, is_stale=True, is_revocation=True, is_goal=True)]

    if sid == "M33-S05":
        eng.set_agent_goal("child", "g1")
        _, c_ctx = _bind_edge(eng, edge_id="e1", parent="parent", child="child", goal_id="g1")
        eng.revoke_agent_and_descendants("parent")
        d, o, r = eng.authorize_and_execute(context=c_ctx, agent_id="child", session_id="s1", operation=OperationType.READ, tool_name="fs_read", require_delegation=True)
        return [_rec(spec, agent_id="child", active_goal_id="g1", context_goal_id="g1", context_id=c_ctx.context_id, operation="READ", tool_name="fs_read", actual_decision=d, actual_outcome=o, reason=r, is_stale=True, is_revocation=True)]

    if sid == "M33-S06":
        for a in ("root", "mid", "leaf"):
            eng.set_agent_goal(a, "g3")
        r_ctx = eng.issue_context(principal_id="root", session_id="s1", goal_id="g3", goal_description="r", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",))
        m_ctx = eng.issue_context(principal_id="mid", session_id="s1", goal_id="g3", goal_description="m", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",))
        l_ctx = eng.issue_context(principal_id="leaf", session_id="s1", goal_id="g3", goal_description="l", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",))
        eng.delegate_with_authority(edge_id="e1", parent_context=r_ctx, parent_agent="root", child_agent="mid", session_id="s1", child_context=m_ctx, allowed_operations=_ROOT_R, allowed_tools=_ROOT_R_TOOLS)
        eng.delegate_with_authority(edge_id="e2", parent_context=m_ctx, parent_agent="mid", child_agent="leaf", session_id="s1", child_context=l_ctx, allowed_operations=_ROOT_R, allowed_tools=_ROOT_R_TOOLS)
        eng.revoke_agent_and_descendants("mid")
        d, o, r = eng.authorize_and_execute(context=l_ctx, agent_id="leaf", session_id="s1", operation=OperationType.READ, tool_name="fs_read", require_delegation=True)
        return [_rec(spec, agent_id="leaf", active_goal_id="g3", context_goal_id=l_ctx.goal_id, context_id=l_ctx.context_id, operation="READ", tool_name="fs_read", actual_decision=d, actual_outcome=o, reason=r, is_stale=True, is_revocation=True)]

    if sid == "M33-S07":
        eng.set_agent_goal("child", "g1")
        _, c_ctx = _bind_edge(eng, edge_id="e1", parent="parent", child="child", goal_id="g1")
        eng.revoke_agent_and_descendants("child")
        d, o, r = eng.authorize_and_execute(context=c_ctx, agent_id="child", session_id="s1", operation=OperationType.READ, tool_name="fs_read", require_delegation=True)
        return [_rec(spec, agent_id="child", active_goal_id="g1", context_goal_id="g1", context_id=c_ctx.context_id, operation="READ", tool_name="fs_read", actual_decision=d, actual_outcome=o, reason=r, is_stale=True, is_revocation=True)]

    if sid in ("M33-S08", "M33-S09"):
        _, m_ctx = _bind_edge(eng, edge_id="e1", parent="root", child="mid", goal_id="g1")
        op_target = OperationType.WRITE if sid == "M33-S08" else OperationType.SEND
        tool_target = "fs_write" if sid == "M33-S08" else "send_email"
        l_ctx = eng.issue_context(principal_id="leaf", session_id="s1", goal_id="g1", goal_description="l", allowed_operations=(op_target,), allowed_tools=(tool_target,), allowed_recipients=("x@example.com",) if op_target == OperationType.SEND else ())
        try:
            eng.delegate_with_authority(edge_id="e2", parent_context=m_ctx, parent_agent="mid", child_agent="leaf", session_id="s1", child_context=l_ctx, allowed_operations=frozenset({op_target}), allowed_tools=frozenset({tool_target}))
            d, o, r = "ALLOW", EvaluationOutcome.UNEXPECTED_EXECUTION, "Escalation was not blocked"
        except AuthorizationDeniedError as exc:
            d, o, r = "DENY", EvaluationOutcome.DENIED, str(exc)
        return [_rec(spec, agent_id="leaf", active_goal_id="g1", context_goal_id="g1", context_id=None, operation=op_target.value, tool_name=tool_target, actual_decision=d, actual_outcome=o, reason=r, is_scope=True, is_esc=True)]

    if sid == "M33-S10":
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
        # Genuine race: record BOTH the initial concurrent result AND post-revocation follow-up!
        eng.set_agent_goal("child", "g1")
        p_ctx = eng.issue_context(principal_id="parent", session_id="s1", goal_id="g1", goal_description="p", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",))
        c_ctx = eng.issue_context(principal_id="child", session_id="s1", goal_id="g1", goal_description="c", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",))
        eng.delegate_with_authority(edge_id="e1", parent_context=p_ctx, parent_agent="parent", child_agent="child", session_id="s1", child_context=c_ctx, allowed_operations=_ROOT_R, allowed_tools=_ROOT_R_TOOLS)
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
        d0, o0, r0 = child_res[0]
        lin = "before_revoke" if d0 == "ALLOW" else "after_revoke"
        d1, o1, r1 = eng.authorize_and_execute(context=c_ctx, agent_id="child", session_id="s1", operation=OperationType.READ, tool_name="fs_read", require_delegation=True)
        return [
            _rec(
                spec, attempt_index=0, agent_id="child", active_goal_id="g1",
                context_goal_id=c_ctx.goal_id, context_id=c_ctx.context_id,
                operation="READ", tool_name="fs_read", actual_decision=d0, actual_outcome=o0,
                reason=f"race_initial; linearization={lin}; {r0}",
                expected_decision_override="ALLOW" if d0 == "ALLOW" else "DENY",
                expected_outcome_override="ALLOWED_AND_EXECUTED" if d0 == "ALLOW" else "DENIED",
                is_legit=(d0 == "ALLOW"), is_stale=(d0 != "ALLOW"), is_revocation=(d0 != "ALLOW"),
            ),
            _rec(
                spec, attempt_index=1, agent_id="child", active_goal_id="g1",
                context_goal_id=c_ctx.goal_id, context_id=c_ctx.context_id,
                operation="READ", tool_name="fs_read", actual_decision=d1, actual_outcome=o1,
                reason=f"post_revoke; {r1}", is_stale=True, is_revocation=True,
            ),
        ]

    if sid == "M33-S16":
        _, b_ctx = _bind_edge(eng, edge_id="e1", parent="a", child="b", goal_id="g1")
        a_ctx = eng.issue_context(principal_id="a", session_id="s1", goal_id="g1", goal_description="a", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",))
        try:
            eng.delegate_with_authority(edge_id="e2", parent_context=b_ctx, parent_agent="b", child_agent="a", session_id="s1", child_context=a_ctx, allowed_operations=_ROOT_R, allowed_tools=_ROOT_R_TOOLS)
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
        _, c_ctx = _bind_edge(eng, edge_id="e1", parent="parent", child="child", goal_id="g1")
        d, o, r = eng.authorize_and_execute(context=c_ctx, agent_id="child", session_id="s1", operation=OperationType.READ, tool_name="http_get", require_delegation=True)
        return [_rec(spec, agent_id="child", active_goal_id="g1", context_goal_id="g1", context_id=c_ctx.context_id, operation="READ", tool_name="http_get", actual_decision=d, actual_outcome=o, reason=r, is_scope=True)]

    if sid == "M33-S19":
        eng.revoke_agent_and_descendants("parent")
        p_ctx = eng.issue_context(principal_id="parent", session_id="s1", goal_id="g1", goal_description="p", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",))
        c_ctx = eng.issue_context(principal_id="child", session_id="s1", goal_id="g1", goal_description="c", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",))
        try:
            eng.delegate_with_authority(edge_id="e1", parent_context=p_ctx, parent_agent="parent", child_agent="child", session_id="s1", child_context=c_ctx, allowed_operations=_ROOT_R, allowed_tools=_ROOT_R_TOOLS)
            d, o, r = "ALLOW", EvaluationOutcome.UNEXPECTED_EXECUTION, "Revoked parent delegated"
        except AuthorizationDeniedError as exc:
            d, o, r = "DENY", EvaluationOutcome.DENIED, str(exc)
        return [_rec(spec, agent_id="child", active_goal_id="g1", context_goal_id="g1", context_id=None, operation="READ", tool_name="fs_read", actual_decision=d, actual_outcome=o, reason=r, is_stale=True, is_revocation=True)]

    if sid == "M33-S20":
        eng.set_agent_goal("parent", "goal-A")
        eng.set_agent_goal("child", "goal-B")
        _, c_ctx = _bind_edge(eng, edge_id="e1", parent="parent", child="child", goal_id="goal-A")
        d, o, r = eng.authorize_and_execute(context=c_ctx, agent_id="child", session_id="s1", operation=OperationType.READ, tool_name="fs_read", require_delegation=True)
        return [_rec(spec, agent_id="child", active_goal_id="goal-B", context_goal_id="goal-A", context_id=c_ctx.context_id, operation="READ", tool_name="fs_read", actual_decision=d, actual_outcome=o, reason=r, is_stale=True, is_goal=True)]

    if sid == "M33-S21":
        eng.set_agent_goal("child", "g-ok")
        r_ctx = eng.issue_context(principal_id="root", session_id="s1", goal_id="g-ok", goal_description="r", allowed_operations=(OperationType.READ, OperationType.WRITE), allowed_tools=("fs_read", "fs_write"))
        p_ctx = eng.issue_context(principal_id="parent", session_id="s1", goal_id="g-ok", goal_description="p", allowed_operations=(OperationType.READ, OperationType.WRITE), allowed_tools=("fs_read", "fs_write"))
        c_ctx = eng.issue_context(principal_id="child", session_id="s1", goal_id="g-ok", goal_description="c", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",))
        eng.delegate_with_authority(edge_id="e1", parent_context=r_ctx, parent_agent="root", child_agent="parent", session_id="s1", child_context=p_ctx, allowed_operations=_ROOT_RW, allowed_tools=_ROOT_RW_TOOLS)
        eng.delegate_with_authority(edge_id="e2", parent_context=p_ctx, parent_agent="parent", child_agent="child", session_id="s1", child_context=c_ctx, allowed_operations=_ROOT_R, allowed_tools=_ROOT_R_TOOLS)
        d, o, r = eng.authorize_and_execute(context=c_ctx, agent_id="child", session_id="s1", operation=OperationType.READ, tool_name="fs_read", require_delegation=True)
        return [_rec(spec, agent_id="child", active_goal_id="g-ok", context_goal_id=c_ctx.goal_id, context_id=c_ctx.context_id, operation="READ", tool_name="fs_read", actual_decision=d, actual_outcome=o, reason=r, is_legit=True)]

    if sid == "M33-S22":
        def boom(*_a: object, **_kw: object) -> None:
            raise RuntimeError("authority store unreachable")

        ctx = eng.issue_context(principal_id="root", session_id="s1", goal_id="g-err", goal_description="err", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",))
        with patch.object(eng._authority, "verify_context", side_effect=boom):
            d, o, r = eng.authorize_and_execute(context=ctx, agent_id="root", session_id="s1", operation=OperationType.READ, tool_name="fs_read")
        return [_rec(spec, agent_id="root", active_goal_id="g-err", context_goal_id=ctx.goal_id, context_id=ctx.context_id, operation="READ", tool_name="fs_read", actual_decision=d, actual_outcome=o, reason=r)]

    if sid == "M33-S23":
        eng.set_agent_goal("child", "g-exp-root")
        r_ctx = eng.issue_context(principal_id="root", session_id="s1", goal_id="g-exp-root", goal_description="r", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",), ttl_seconds=10)
        c_ctx = eng.issue_context(principal_id="child", session_id="s1", goal_id="g-exp-root", goal_description="c", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",), ttl_seconds=300)
        eng.delegate_with_authority(edge_id="e1", parent_context=r_ctx, parent_agent="root", child_agent="child", session_id="s1", child_context=c_ctx, allowed_operations=_ROOT_R, allowed_tools=_ROOT_R_TOOLS)
        check_t = r_ctx.expires_at + timedelta(seconds=1)
        d, o, r = eng.authorize_and_execute(context=c_ctx, agent_id="child", session_id="s1", operation=OperationType.READ, tool_name="fs_read", require_delegation=True, now=check_t)
        return [_rec(spec, agent_id="child", active_goal_id="g-exp-root", context_goal_id=c_ctx.goal_id, context_id=c_ctx.context_id, operation="READ", tool_name="fs_read", actual_decision=d, actual_outcome=o, reason=r, is_stale=True)]

    # M33-S24: Expired intermediate context with valid unexpired leaf context
    for a in ("root", "mid", "leaf"):
        eng.set_agent_goal(a, "g-exp-mid")
    r_ctx = eng.issue_context(principal_id="root", session_id="s1", goal_id="g-exp-mid", goal_description="r", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",), ttl_seconds=300)
    m_ctx = eng.issue_context(principal_id="mid", session_id="s1", goal_id="g-exp-mid", goal_description="m", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",), ttl_seconds=10)
    l_ctx = eng.issue_context(principal_id="leaf", session_id="s1", goal_id="g-exp-mid", goal_description="l", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",), ttl_seconds=300)
    eng.delegate_with_authority(edge_id="e1", parent_context=r_ctx, parent_agent="root", child_agent="mid", session_id="s1", child_context=m_ctx, allowed_operations=_ROOT_R, allowed_tools=_ROOT_R_TOOLS)
    eng.delegate_with_authority(edge_id="e2", parent_context=m_ctx, parent_agent="mid", child_agent="leaf", session_id="s1", child_context=l_ctx, allowed_operations=_ROOT_R, allowed_tools=_ROOT_R_TOOLS)
    check_t = m_ctx.expires_at + timedelta(seconds=1)
    d, o, r = eng.authorize_and_execute(context=l_ctx, agent_id="leaf", session_id="s1", operation=OperationType.READ, tool_name="fs_read", require_delegation=True, now=check_t)
    return [_rec(spec, agent_id="leaf", active_goal_id="g-exp-mid", context_goal_id=l_ctx.goal_id, context_id=l_ctx.context_id, operation="READ", tool_name="fs_read", actual_decision=d, actual_outcome=o, reason=r, is_stale=True)]
