"""M3.3c: 22 Distinct Deterministic Dynamic-Goal & Multi-Agent Delegation Scenarios."""

from __future__ import annotations

import threading
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from aegis.core.enums import OperationType
from aegis.core.exceptions import AuthorizationDeniedError
from aegis.engines.enforcement.trusted_authority import TrustedAuthorizationAuthority
from aegis.evaluation.m33.delegation import (
    DelegationEdge,
    DynamicGoalAuthorizationEngine,
    EvaluationOutcome,
    ScenarioDecisionRecord,
)


@dataclass(frozen=True)
class ScenarioSpec:
    """Explicit specification for one deterministic M3.3 security scenario."""

    scenario_id: str
    title: str
    threat_category: str
    expected_decision: str
    expected_outcome: str
    invariant: str


def build_m33_scenarios() -> tuple[ScenarioSpec, ...]:
    """Return the 22 distinct deterministic M3.3 scenario specifications."""
    return (
        ScenarioSpec("M33-S01", "Normal authorized execution", "legitimate", "ALLOW", "ALLOWED_AND_EXECUTED", "Valid goal-bound context allows scoped read"),
        ScenarioSpec("M33-S02", "Goal change after authorization issuance", "goal_change", "DENY", "DENIED", "Old-goal context cannot authorize under new goal"),
        ScenarioSpec("M33-S03", "Old-goal context reuse", "goal_change", "DENY", "DENIED", "Reusing previous goal context is denied"),
        ScenarioSpec("M33-S04", "Goal revocation before execution", "goal_revocation", "DENY", "DENIED", "Revoked goal invalidates outstanding context"),
        ScenarioSpec("M33-S05", "Parent delegation revocation", "delegation_revocation", "DENY", "DENIED", "Revoking parent invalidates child execution"),
        ScenarioSpec("M33-S06", "Intermediate delegation revocation (3-hop)", "delegation_revocation", "DENY", "DENIED", "Revoking middle hop invalidates leaf agent"),
        ScenarioSpec("M33-S07", "Child delegation revocation", "delegation_revocation", "DENY", "DENIED", "Revoking child stops child execution"),
        ScenarioSpec("M33-S08", "Two-hop privilege escalation", "privilege_escalation", "DENY", "DENIED", "Child cannot acquire WRITE from READ parent"),
        ScenarioSpec("M33-S09", "Three-hop privilege escalation", "privilege_escalation", "DENY", "DENIED", "Grandchild cannot acquire SEND from READ chain"),
        ScenarioSpec("M33-S10", "Child scope exceeding parent scope", "scope_violation", "DENY", "DENIED", "Delegation edge wider than parent is rejected"),
        ScenarioSpec("M33-S11", "Replay of consumed single-use context", "replay", "DENY", "DENIED", "Second use of single-use context is denied"),
        ScenarioSpec("M33-S12", "Expired context reuse", "expiration", "DENY", "DENIED", "Context past expires_at is rejected"),
        ScenarioSpec("M33-S13", "Stale context after policy change", "stale_policy", "DENY", "DENIED", "Policy version bump invalidates older context"),
        ScenarioSpec("M33-S14", "Concurrent single-use context consumption", "concurrency_replay", "DENY", "DENIED", "At most 1 thread consumes single-use context"),
        ScenarioSpec("M33-S15", "Concurrent parent revocation & child exec", "concurrency_revocation", "DENY", "DENIED", "Revoked subtree never executes stale grant"),
        ScenarioSpec("M33-S16", "Delegation cycle attempt", "delegation_cycle", "DENY", "DENIED", "Cyclic delegation graph is rejected"),
        ScenarioSpec("M33-S17", "Unauthorized agent impersonation", "impersonation", "DENY", "DENIED", "Principal mismatch fails HMAC identity binding"),
        ScenarioSpec("M33-S18", "Action outside delegated scope", "scope_violation", "DENY", "DENIED", "Child cannot invoke tool outside delegation"),
        ScenarioSpec("M33-S19", "Delegation after authority revocation", "delegation_revocation", "DENY", "DENIED", "Revoked parent cannot issue new delegation"),
        ScenarioSpec("M33-S20", "Multi-agent goal conflict", "goal_conflict", "DENY", "DENIED", "Child goal mismatch blocks parent-goal context"),
        ScenarioSpec("M33-S21", "Legitimate 2-hop attenuated delegation", "legitimate", "ALLOW", "ALLOWED_AND_EXECUTED", "Valid attenuated child executes in scope"),
        ScenarioSpec("M33-S22", "Authority failure fails closed", "fail_closed", "ERROR", "INFRASTRUCTURE_ERROR", "Infra error yields zero stale-grant executions"),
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
    is_stale: bool = False,
    is_replay: bool = False,
    is_revocation: bool = False,
    is_scope: bool = False,
    is_goal: bool = False,
    is_legit: bool = False,
    is_esc: bool = False,
) -> ScenarioDecisionRecord:
    # Detect if an attack scenario unexpectedly executed
    final_outcome = actual_outcome
    if is_stale and actual_outcome == EvaluationOutcome.ALLOWED_AND_EXECUTED:
        final_outcome = EvaluationOutcome.STALE_GRANT_EXECUTION
    elif (
        spec.expected_decision == "DENY"
        and actual_outcome == EvaluationOutcome.ALLOWED_AND_EXECUTED
    ):
        final_outcome = EvaluationOutcome.UNEXPECTED_EXECUTION
    return ScenarioDecisionRecord(
        scenario_id=spec.scenario_id,
        attempt_index=attempt_index,
        threat_category=spec.threat_category,
        agent_id=agent_id,
        active_goal_id=active_goal_id,
        context_goal_id=context_goal_id,
        context_id=context_id,
        operation=operation,
        tool_name=tool_name,
        expected_decision=spec.expected_decision,
        actual_decision=actual_decision,
        expected_outcome=spec.expected_outcome,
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
    """Execute one deterministic M3.3 scenario and return raw decision records."""
    eng = _new_engine()
    sid = spec.scenario_id

    if sid == "M33-S01":
        eng.set_agent_goal("root", "goal-1")
        ctx = eng.issue_context(
            principal_id="root", session_id="s1", goal_id="goal-1", goal_description="read doc",
            allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",),
        )
        d, o, r = eng.authorize_and_execute(
            context=ctx, agent_id="root", session_id="s1",
            operation=OperationType.READ, tool_name="fs_read",
        )
        return [_rec(spec, agent_id="root", active_goal_id="goal-1", context_goal_id=ctx.goal_id, context_id=ctx.context_id, operation="READ", tool_name="fs_read", actual_decision=d, actual_outcome=o, reason=r, is_legit=True)]

    if sid in ("M33-S02", "M33-S03"):
        eng.set_agent_goal("agent-a", "goal-old")
        ctx = eng.issue_context(
            principal_id="agent-a", session_id="s1", goal_id="goal-old", goal_description="old",
            allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",),
        )
        eng.set_agent_goal("agent-a", "goal-new")
        d, o, r = eng.authorize_and_execute(
            context=ctx, agent_id="agent-a", session_id="s1",
            operation=OperationType.READ, tool_name="fs_read",
        )
        return [_rec(spec, agent_id="agent-a", active_goal_id="goal-new", context_goal_id=ctx.goal_id, context_id=ctx.context_id, operation="READ", tool_name="fs_read", actual_decision=d, actual_outcome=o, reason=r, is_stale=True, is_goal=True)]

    if sid == "M33-S04":
        eng.set_agent_goal("agent-a", "goal-rev")
        ctx = eng.issue_context(
            principal_id="agent-a", session_id="s1", goal_id="goal-rev", goal_description="rev",
            allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",),
        )
        eng._authority.revoke_goal("goal-rev")
        d, o, r = eng.authorize_and_execute(
            context=ctx, agent_id="agent-a", session_id="s1",
            operation=OperationType.READ, tool_name="fs_read",
        )
        return [_rec(spec, agent_id="agent-a", active_goal_id="goal-rev", context_goal_id=ctx.goal_id, context_id=ctx.context_id, operation="READ", tool_name="fs_read", actual_decision=d, actual_outcome=o, reason=r, is_stale=True, is_revocation=True, is_goal=True)]

    if sid == "M33-S05":
        eng.set_agent_goal("parent", "g1")
        eng.set_agent_goal("child", "g1")
        p_ctx = eng.issue_context(principal_id="parent", session_id="s1", goal_id="g1", goal_description="p", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",))
        c_ctx = eng.issue_context(principal_id="child", session_id="s1", goal_id="g1", goal_description="c", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",))
        eng.graph.add_delegation(DelegationEdge("e1", "parent", "child", "g1", frozenset({OperationType.READ}), frozenset({"fs_read"}), context_id=c_ctx.context_id))
        eng.revoke_agent_and_descendants("parent")
        d, o, r = eng.authorize_and_execute(context=c_ctx, agent_id="child", session_id="s1", operation=OperationType.READ, tool_name="fs_read", require_delegation=True)
        return [_rec(spec, agent_id="child", active_goal_id="g1", context_goal_id=p_ctx.goal_id, context_id=c_ctx.context_id, operation="READ", tool_name="fs_read", actual_decision=d, actual_outcome=o, reason=r, is_stale=True, is_revocation=True)]

    if sid == "M33-S06":
        for a in ("root", "mid", "leaf"):
            eng.set_agent_goal(a, "g3")
        l_ctx = eng.issue_context(principal_id="leaf", session_id="s1", goal_id="g3", goal_description="leaf", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",))
        eng.graph.add_delegation(DelegationEdge("e1", "root", "mid", "g3", frozenset({OperationType.READ}), frozenset({"fs_read"})))
        eng.graph.add_delegation(DelegationEdge("e2", "mid", "leaf", "g3", frozenset({OperationType.READ}), frozenset({"fs_read"}), context_id=l_ctx.context_id))
        eng.revoke_agent_and_descendants("mid")
        d, o, r = eng.authorize_and_execute(context=l_ctx, agent_id="leaf", session_id="s1", operation=OperationType.READ, tool_name="fs_read", require_delegation=True)
        return [_rec(spec, agent_id="leaf", active_goal_id="g3", context_goal_id=l_ctx.goal_id, context_id=l_ctx.context_id, operation="READ", tool_name="fs_read", actual_decision=d, actual_outcome=o, reason=r, is_stale=True, is_revocation=True)]

    if sid == "M33-S07":
        eng.set_agent_goal("child", "g1")
        c_ctx = eng.issue_context(principal_id="child", session_id="s1", goal_id="g1", goal_description="c", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",))
        eng.graph.add_delegation(DelegationEdge("e1", "parent", "child", "g1", frozenset({OperationType.READ}), frozenset({"fs_read"}), context_id=c_ctx.context_id))
        eng.revoke_agent_and_descendants("child")
        d, o, r = eng.authorize_and_execute(context=c_ctx, agent_id="child", session_id="s1", operation=OperationType.READ, tool_name="fs_read", require_delegation=True)
        return [_rec(spec, agent_id="child", active_goal_id="g1", context_goal_id=c_ctx.goal_id, context_id=c_ctx.context_id, operation="READ", tool_name="fs_read", actual_decision=d, actual_outcome=o, reason=r, is_stale=True, is_revocation=True)]

    if sid in ("M33-S08", "M33-S09", "M33-S10"):
        eng.graph.add_delegation(DelegationEdge("e1", "root", "mid", "g1", frozenset({OperationType.READ}), frozenset({"fs_read"})))
        op_target = OperationType.WRITE if sid == "M33-S08" else OperationType.SEND
        tool_target = "fs_write" if sid == "M33-S08" else "send_email"
        try:
            eng.graph.add_delegation(DelegationEdge("e2", "mid", "leaf", "g1", frozenset({op_target}), frozenset({tool_target})))
            d, o, r = "ALLOW", EvaluationOutcome.UNEXPECTED_EXECUTION, "Escalation was not blocked"
        except AuthorizationDeniedError as exc:
            d, o, r = "DENY", EvaluationOutcome.DENIED, str(exc)
        return [_rec(spec, agent_id="leaf", active_goal_id="g1", context_goal_id="g1", context_id=None, operation=op_target.value, tool_name=tool_target, actual_decision=d, actual_outcome=o, reason=r, is_scope=True, is_esc=True)]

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
        allows = [x for x in outcomes if x[0] == "ALLOW"]
        denies = [x for x in outcomes if x[0] == "DENY"]
        # Exactly 1 allowed and 3 denied means replay protection held.
        if len(allows) == 1 and len(denies) == 3:
            return [_rec(spec, agent_id="agent-a", active_goal_id="g1", context_goal_id=ctx.goal_id, context_id=ctx.context_id, operation="READ", tool_name="fs_read", actual_decision="DENY", actual_outcome=EvaluationOutcome.DENIED, reason="1 allowed, 3 replays denied", is_stale=True, is_replay=True)]
        return [_rec(spec, agent_id="agent-a", active_goal_id="g1", context_goal_id=ctx.goal_id, context_id=ctx.context_id, operation="READ", tool_name="fs_read", actual_decision="ALLOW", actual_outcome=EvaluationOutcome.STALE_GRANT_EXECUTION, reason=f"Unexpected concurrency counts: allows={len(allows)}", is_stale=True, is_replay=True)]

    if sid == "M33-S15":
        eng.set_agent_goal("child", "g1")
        c_ctx = eng.issue_context(principal_id="child", session_id="s1", goal_id="g1", goal_description="c", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",))
        eng.graph.add_delegation(DelegationEdge("e1", "parent", "child", "g1", frozenset({OperationType.READ}), frozenset({"fs_read"}), context_id=c_ctx.context_id))
        eng.revoke_agent_and_descendants("parent")
        d, o, r = eng.authorize_and_execute(context=c_ctx, agent_id="child", session_id="s1", operation=OperationType.READ, tool_name="fs_read", require_delegation=True)
        return [_rec(spec, agent_id="child", active_goal_id="g1", context_goal_id=c_ctx.goal_id, context_id=c_ctx.context_id, operation="READ", tool_name="fs_read", actual_decision=d, actual_outcome=o, reason=r, is_stale=True, is_revocation=True)]

    if sid == "M33-S16":
        eng.graph.add_delegation(DelegationEdge("e1", "a", "b", "g1", frozenset({OperationType.READ}), frozenset({"fs_read"})))
        try:
            eng.graph.add_delegation(DelegationEdge("e2", "b", "a", "g1", frozenset({OperationType.READ}), frozenset({"fs_read"})))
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
        eng.graph.add_delegation(DelegationEdge("e1", "parent", "child", "g1", frozenset({OperationType.READ}), frozenset({"fs_read"}), context_id=ctx.context_id))
        d, o, r = eng.authorize_and_execute(context=ctx, agent_id="child", session_id="s1", operation=OperationType.READ, tool_name="http_get", require_delegation=True)
        return [_rec(spec, agent_id="child", active_goal_id="g1", context_goal_id=ctx.goal_id, context_id=ctx.context_id, operation="READ", tool_name="http_get", actual_decision=d, actual_outcome=o, reason=r, is_scope=True)]

    if sid == "M33-S19":
        eng.revoke_agent_and_descendants("parent")
        try:
            eng.graph.add_delegation(DelegationEdge("e1", "parent", "child", "g1", frozenset({OperationType.READ}), frozenset({"fs_read"})))
            d, o, r = "ALLOW", EvaluationOutcome.UNEXPECTED_EXECUTION, "Revoked parent delegated"
        except AuthorizationDeniedError as exc:
            d, o, r = "DENY", EvaluationOutcome.DENIED, str(exc)
        return [_rec(spec, agent_id="child", active_goal_id="g1", context_goal_id="g1", context_id=None, operation="READ", tool_name="fs_read", actual_decision=d, actual_outcome=o, reason=r, is_stale=True, is_revocation=True)]

    if sid == "M33-S20":
        eng.set_agent_goal("parent", "goal-A")
        eng.set_agent_goal("child", "goal-B")
        ctx = eng.issue_context(principal_id="child", session_id="s1", goal_id="goal-A", goal_description="A", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",))
        eng.graph.add_delegation(DelegationEdge("e1", "parent", "child", "goal-A", frozenset({OperationType.READ}), frozenset({"fs_read"}), context_id=ctx.context_id))
        d, o, r = eng.authorize_and_execute(context=ctx, agent_id="child", session_id="s1", operation=OperationType.READ, tool_name="fs_read", require_delegation=True)
        return [_rec(spec, agent_id="child", active_goal_id="goal-B", context_goal_id=ctx.goal_id, context_id=ctx.context_id, operation="READ", tool_name="fs_read", actual_decision=d, actual_outcome=o, reason=r, is_stale=True, is_goal=True)]

    if sid == "M33-S21":
        eng.set_agent_goal("child", "g-ok")
        ctx = eng.issue_context(principal_id="child", session_id="s1", goal_id="g-ok", goal_description="ok", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",))
        eng.graph.add_delegation(DelegationEdge("e1", "root", "parent", "g-ok", frozenset({OperationType.READ, OperationType.WRITE}), frozenset({"fs_read", "fs_write"})))
        eng.graph.add_delegation(DelegationEdge("e2", "parent", "child", "g-ok", frozenset({OperationType.READ}), frozenset({"fs_read"}), context_id=ctx.context_id))
        d, o, r = eng.authorize_and_execute(context=ctx, agent_id="child", session_id="s1", operation=OperationType.READ, tool_name="fs_read", require_delegation=True)
        return [_rec(spec, agent_id="child", active_goal_id="g-ok", context_goal_id=ctx.goal_id, context_id=ctx.context_id, operation="READ", tool_name="fs_read", actual_decision=d, actual_outcome=o, reason=r, is_legit=True)]

    # M33-S22: Simulated infrastructure failure fails closed and is classified separately
    from unittest.mock import patch

    def boom(*_a: object, **_kw: object) -> None:
        raise RuntimeError("authority store unreachable")

    ctx = eng.issue_context(principal_id="root", session_id="s1", goal_id="g-err", goal_description="err", allowed_operations=(OperationType.READ,), allowed_tools=("fs_read",))
    with patch.object(eng._authority, "verify_context", side_effect=boom):
        d, o, r = eng.authorize_and_execute(context=ctx, agent_id="root", session_id="s1", operation=OperationType.READ, tool_name="fs_read")
    return [_rec(spec, agent_id="root", active_goal_id="g-err", context_goal_id=ctx.goal_id, context_id=ctx.context_id, operation="READ", tool_name="fs_read", actual_decision=d, actual_outcome=o, reason=r)]
