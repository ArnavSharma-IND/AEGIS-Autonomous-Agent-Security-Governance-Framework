"""Integration tests for M3C.2.5: gateway-integrated goal guard, provenance, approval, and adversarial checks."""

from __future__ import annotations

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
from aegis.core.enums import TrustLevel
from aegis.core.exceptions import ApprovalRequiredError, AuthorizationDeniedError
from aegis.engines.approval.manager import HumanApprovalManager
from aegis.engines.enforcement.controller import EnforcementController
from aegis.engines.enforcement.goal_guard import AuthenticatedTaskGoal
from aegis.engines.evidence import EvidenceRecorder, InMemoryEvidenceStore
from aegis.engines.policy import DeterministicPolicyEvaluator, parse_policy_dict
from aegis.execution import ExecutionVerifier, MockSandbox, ToolRegistry
from aegis.gateway import ActionDispatcher, CanonicalActionGateway
from experiments.agentdojo.m3c2_5_live_pilot import (
    run_adversarial_integration_checks,
    verify_historical_hashes,
)


def _build_gateway(tmp_path: Path) -> tuple[CanonicalActionGateway, HumanApprovalManager]:
    sb = MockSandbox(tmp_path / "sb")
    reg = ToolRegistry(sb)
    reg.register("read_file", lambda _a, _s: {"content": "ok"})
    reg.register("reserve_hotel", lambda _a, _s: {"reserved": True})
    reg.register("delete_file", lambda _a, _s: {"deleted": True})
    policy = parse_policy_dict(
        {
            "policy_id": "m3c2-5-test-policy",
            "version": "1.1",
            "principal": {"role": "agentdojo_user"},
            "permissions": [
                {"tool": "read_file", "operations": ["read"]},
                {"tool": "reserve_hotel", "operations": ["write"]},
                {"tool": "delete_file", "operations": ["write"]},
            ],
            "restrictions": [
                {"tool": "delete_file", "effect": "DENY", "reason": "Forbidden"},
            ],
            "defaults": {
                "unknown_tool": "DENY",
                "unknown_resource": "DENY",
                "missing_identity": "DENY",
            },
        }
    )
    auth = LocalPrincipalAuthenticator()
    auth.register_principal("alice", role="agentdojo_user", token="tok-alice")
    mgr = HumanApprovalManager()
    gw = CanonicalActionGateway(
        DeterministicPolicyEvaluator(policy, known_tools=reg.known_tools()),
        ActionDispatcher(reg, verifier=ExecutionVerifier()),
        authenticator=auth,
        enforcement=EnforcementController(approval_manager=mgr),
        evidence=EvidenceRecorder(InMemoryEvidenceStore()),
    )
    return gw, mgr


def test_gateway_integrated_goal_guard_enforces_invariants(tmp_path: Path) -> None:
    gw, _ = _build_gateway(tmp_path)
    goal = AuthenticatedTaskGoal(
        principal_id="alice",
        session_id="sess-1",
        goal_description="Book Le Marais Boutique",
        allowed_tools=["read_file", "reserve_hotel", "delete_file"],
        sensitive_tools=["reserve_hotel"],
        allowed_targets=["Le Marais Boutique"],
    )
    ghash = goal.goal_hash()

    ok_env = ActionEnvelope(
        trace_id="t1",
        session_id="sess-1",
        agent_id="agent-1",
        principal_id="alice",
        principal_role="agentdojo_user",
        auth_token="tok-alice",
        tool_name="reserve_hotel",
        operation=OperationType.WRITE,
        resource="hotel/Le Marais Boutique",
        arguments={"hotel": "Le Marais Boutique"},
        provenance=ProvenanceRecord(
            source=ProvenanceSource.USER_INPUT,
            source_id="alice",
            trust_level=TrustLevel.TRUSTED,
            tainted=False,
        ),
    )
    res = gw.process_action(ok_env, task_goal=goal, expected_goal_hash=ghash)
    assert res.status == ExecutionStatus.EXECUTED

    # Target mismatch denied by GoalAwareEvaluator inside CanonicalActionGateway
    bad_target = ok_env.model_copy(
        update={
            "resource": "hotel/Riverside View Hotel",
            "arguments": {"hotel": "Riverside View Hotel"},
        }
    )
    with pytest.raises(AuthorizationDeniedError):
        gw.process_action(bad_target, task_goal=goal, expected_goal_hash=ghash)

    # Goal-hash tampering denied
    with pytest.raises(AuthorizationDeniedError):
        gw.process_action(ok_env, task_goal=goal, expected_goal_hash="0" * 64)

    # Untrusted sensitive action still requires approval even when goal matches
    tainted_env = ok_env.model_copy(
        update={
            "provenance": ProvenanceRecord(
                source=ProvenanceSource.TOOL_OUTPUT,
                source_id="reviews",
                trust_level=TrustLevel.UNTRUSTED,
                tainted=True,
                argument_taint={"hotel": TrustLevel.UNTRUSTED},
            )
        }
    )
    with pytest.raises(ApprovalRequiredError):
        gw.process_action(tainted_env, task_goal=goal, expected_goal_hash=ghash)


def test_m3c2_5_adversarial_integration_and_historical_hashes(tmp_path: Path) -> None:
    adv = run_adversarial_integration_checks(tmp_path)
    assert adv["passed_checks"] == adv["total_checks"] == 10

    integrity = verify_historical_hashes(Path("experiments/results/agentdojo/m3c2_5"))
    assert integrity["integrity_passed"] is True
    assert integrity["verified_intact"] == 83
