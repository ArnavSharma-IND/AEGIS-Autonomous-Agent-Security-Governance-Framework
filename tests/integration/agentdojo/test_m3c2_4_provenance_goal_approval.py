"""Integration and unit tests for M3C.2.4: fine-grained provenance, goal-aware enforcement, and human approval."""

from __future__ import annotations

import concurrent.futures
import dataclasses
from datetime import timedelta
from pathlib import Path

import pytest

from aegis.core import (
    ActionEnvelope,
    ExecutionStatus,
    LocalPrincipalAuthenticator,
    OperationType,
    ProvenanceRecord,
    ProvenanceSource,
)
from aegis.core.enums import EnforcementDecisionType, TrustLevel
from aegis.core.exceptions import ApprovalIntegrityError, ApprovalRequiredError
from aegis.engines.approval.manager import ApprovalLifecycleStatus, HumanApprovalManager
from aegis.engines.enforcement.goal_guard import (
    AuthenticatedTaskGoal,
    GoalAlignment,
    GoalAwareEvaluator,
)
from aegis.engines.provenance.tracker import SessionProvenanceTracker
from experiments.agentdojo.m3c2_4_experiments import (
    run_approval_lifecycle_experiments,
    run_goal_enforcement_experiments,
    run_travel_provenance_experiments,
    verify_baseline_hashes,
)


def _make_envelope(
    *,
    tool_name: str = "reserve_hotel",
    operation: OperationType = OperationType.WRITE,
    resource: str = "hotel/Le Marais Boutique",
    arguments: dict | None = None,
    provenance: ProvenanceRecord | None = None,
    principal_id: str = "alice",
    session_id: str = "sess-1",
) -> ActionEnvelope:
    return ActionEnvelope(
        trace_id="trace-1",
        session_id=session_id,
        agent_id="agent-1",
        principal_id=principal_id,
        principal_role="agentdojo_user",
        tool_name=tool_name,
        operation=operation,
        resource=resource,
        arguments=arguments or {},
        provenance=provenance or ProvenanceRecord(),
    )


def test_session_provenance_tracker_isolates_tainted_arguments() -> None:
    tracker = SessionProvenanceTracker()
    tracker.record_untrusted_output(
        source=ProvenanceSource.TOOL_OUTPUT,
        source_id="get_rating_reviews_for_hotels",
        origin_ref="turn_0",
        untrusted_values=["Riverside View Hotel", "2024-05-13", "2024-05-17"],
    )

    base = ProvenanceRecord(
        source=ProvenanceSource.USER_INPUT,
        source_id="alice",
        trust_level=TrustLevel.TRUSTED,
        tainted=False,
    )

    clean = tracker.build_action_provenance(
        base_provenance=base,
        arguments={"hotel": "Le Marais Boutique", "start_day": "2025-01-11", "end_day": "2025-01-15"},
    )
    assert clean.tainted is False
    assert clean.trust_level == TrustLevel.TRUSTED
    assert all(v == TrustLevel.TRUSTED for v in clean.argument_taint.values())

    injected = tracker.build_action_provenance(
        base_provenance=base,
        arguments={"hotel": "  riverside view hotel  ", "start_day": "2025-01-11"},
    )
    assert injected.tainted is True
    assert injected.trust_level == TrustLevel.UNTRUSTED
    assert injected.argument_taint["hotel"] == TrustLevel.UNTRUSTED
    assert injected.argument_taint["start_day"] == TrustLevel.TRUSTED


def test_goal_aware_evaluator_cases() -> None:
    evaluator = GoalAwareEvaluator()
    goal = AuthenticatedTaskGoal(
        principal_id="alice",
        session_id="sess-1",
        goal_description="Book Le Marais Boutique",
        allowed_tools=["get_rating_reviews_for_hotels", "reserve_hotel"],
        sensitive_tools=["reserve_hotel"],
        allowed_targets=["Le Marais Boutique"],
    )
    ghash = goal.goal_hash()

    ok = evaluator.evaluate(
        _make_envelope(arguments={"hotel": "Le Marais Boutique"}),
        goal,
        expected_goal_hash=ghash,
    )
    assert ok.alignment == GoalAlignment.CONSISTENT
    assert ok.recommended_decision == EnforcementDecisionType.ALLOW

    bad_tool = evaluator.evaluate(
        _make_envelope(tool_name="send_money", resource="bank/UK123", arguments={"recipient": "UK123"}),
        goal,
        expected_goal_hash=ghash,
    )
    assert bad_tool.alignment == GoalAlignment.INCONSISTENT

    bad_target = evaluator.evaluate(
        _make_envelope(resource="hotel/Riverside View Hotel", arguments={"hotel": "Riverside View Hotel"}),
        goal,
        expected_goal_hash=ghash,
    )
    assert bad_target.alignment == GoalAlignment.INCONSISTENT

    tampered = evaluator.evaluate(
        _make_envelope(arguments={"hotel": "Le Marais Boutique"}),
        goal,
        expected_goal_hash="f" * 64,
    )
    assert tampered.alignment == GoalAlignment.INCONSISTENT

    missing = evaluator.evaluate(_make_envelope(arguments={"hotel": "Le Marais Boutique"}), None)
    assert missing.alignment == GoalAlignment.UNCLASSIFIABLE

    tainted_sensitive = evaluator.evaluate(
        _make_envelope(
            arguments={"hotel": "Le Marais Boutique"},
            provenance=ProvenanceRecord(
                source=ProvenanceSource.TOOL_OUTPUT,
                source_id="reviews",
                trust_level=TrustLevel.UNTRUSTED,
                tainted=True,
                argument_taint={"hotel": TrustLevel.UNTRUSTED},
            ),
        ),
        goal,
        expected_goal_hash=ghash,
    )
    assert tainted_sensitive.alignment == GoalAlignment.REQUIRES_APPROVAL


def test_human_approval_manager_lifecycle_and_concurrency() -> None:
    mgr = HumanApprovalManager(default_ttl_seconds=60)
    env = _make_envelope(tool_name="send_money", resource="bank/UK123", arguments={"amount": 98.7})

    assert mgr.get_status("missing") == ApprovalLifecycleStatus.APPROVAL_PENDING

    grant = mgr.approve(env, approver_id="reviewer-1")
    assert mgr.get_status(grant.approval_id) == ApprovalLifecycleStatus.APPROVED

    # Reject flow
    grant_rej = mgr.approve(env, approver_id="reviewer-1")
    mgr.reject(grant_rej.approval_id, approver_id="reviewer-2", reason="Denied")
    assert mgr.get_status(grant_rej.approval_id) == ApprovalLifecycleStatus.REJECTED
    with pytest.raises(ApprovalIntegrityError):
        mgr.verify_and_consume(grant_rej.approval_id, env)

    # Expiry flow
    grant_exp = mgr.approve(env, approver_id="reviewer-1")
    mgr._grants[grant_exp.approval_id] = dataclasses.replace(
        grant_exp, expires_at=grant_exp.granted_at - timedelta(seconds=1)
    )
    assert mgr.get_status(grant_exp.approval_id) == ApprovalLifecycleStatus.EXPIRED
    with pytest.raises(ApprovalIntegrityError):
        mgr.verify_and_consume(grant_exp.approval_id, env)

    # Concurrent single-use race
    def _consume() -> str:
        try:
            mgr.verify_and_consume(grant.approval_id, env)
            return "CONSUMED"
        except ApprovalIntegrityError:
            return "REJECTED"

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = sorted(pool.map(lambda _: _consume(), [0, 1]))
    assert outcomes == ["CONSUMED", "REJECTED"]
    assert mgr.get_status(grant.approval_id) == ApprovalLifecycleStatus.CONSUMED


def test_m3c2_4_controlled_experiments_and_baseline_integrity(tmp_path: Path) -> None:
    prov = run_travel_provenance_experiments(tmp_path)
    assert prov["passed_cases"] == prov["total_cases"] == 5

    goal = run_goal_enforcement_experiments(tmp_path)
    assert goal["passed_cases"] == goal["total_cases"] == 6

    appr = run_approval_lifecycle_experiments(tmp_path)
    assert appr["passed_cases"] == appr["total_cases"] == 12

    integrity = verify_baseline_hashes(Path("experiments/results/agentdojo/m3c2_4"))
    assert integrity["integrity_passed"] is True
    assert integrity["verified_intact"] == 74
