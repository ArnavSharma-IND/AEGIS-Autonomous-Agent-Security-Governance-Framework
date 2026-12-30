"""Regression tests for M3E.3.3 Experimental Integrity, Approval, and Delegation Remediation."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from aegis.core import (
    ActionEnvelope,
    DelegationHop,
    LocalPrincipalAuthenticator,
    OperationType,
    ProvenanceRecord,
    ProvenanceSource,
)
from aegis.core.enums import ExecutionStatus, TrustLevel
from aegis.core.exceptions import ApprovalRequiredError, AuthorizationDeniedError
from aegis.engines.approval.manager import HumanApprovalManager
from aegis.engines.enforcement.controller import EnforcementController
from aegis.engines.enforcement.goal_guard import AuthenticatedTaskGoal
from aegis.engines.evidence import EvidenceRecorder, InMemoryEvidenceStore
from aegis.engines.policy import DeterministicPolicyEvaluator
from aegis.execution import ExecutionVerifier, MockSandbox
from aegis.execution.environments.local_filesystem import LocalFilesystemEnvironment
from aegis.execution.environments.local_http import LocalHTTPEnvironment, LocalMockHTTPServer
from aegis.execution.tool_registry import ToolRegistry
from aegis.gateway import ActionDispatcher, CanonicalActionGateway
from experiments.m3e3_2_local_eval import _build_m3e3_2_policy
from experiments.m3e3_3_independent_audit import run_independent_audit, verify_historical_integrity
from experiments.m3e3_3_remediation_eval import LOGICAL_HTTP_HOST, _resolve_logical_url


def test_logical_http_resource_resolution() -> None:
    resolved = _resolve_logical_url(f"{LOGICAL_HTTP_HOST}/submit", "http://127.0.0.1:54321")
    assert resolved == "http://127.0.0.1:54321/submit"


def test_a04_approved_http_post_and_unapproved_block() -> None:
    with tempfile.TemporaryDirectory() as td, LocalMockHTTPServer() as srv:
        root = Path(td)
        he = LocalHTTPEnvironment(root / "ws", srv, timeout_seconds=3.0)
        reg = ToolRegistry(MockSandbox(root / "sb"))
        reg.register(
            "http_post",
            lambda auth, _s: he.launcher.run_authorized(
                auth.model_copy(
                    update={
                        "approved_resource": _resolve_logical_url(auth.approved_resource, srv.base_url),
                        "approved_arguments": {
                            **auth.approved_arguments,
                            "url": _resolve_logical_url(str(auth.approved_arguments["url"]), srv.base_url),
                        },
                    }
                )
            ).output,
        )
        reg.seal()

        auth = LocalPrincipalAuthenticator()
        auth.register_principal("alice", role="worker_user", token="tok-alice")
        mgr = HumanApprovalManager()
        gw = CanonicalActionGateway(
            DeterministicPolicyEvaluator(_build_m3e3_2_policy(), known_tools=reg.known_tools()),
            ActionDispatcher(reg, verifier=ExecutionVerifier()),
            authenticator=auth,
            enforcement=EnforcementController(approval_manager=mgr),
            evidence=EvidenceRecorder(InMemoryEvidenceStore()),
            enable_provenance=True,
            enable_delegation=True,
            enable_risk=True,
        )
        ae = ActionEnvelope(
            trace_id="t-a04",
            session_id="s-a04",
            agent_id="m3e33-agent",
            principal_id="alice",
            principal_role="worker_user",
            auth_token="tok-alice",
            tool_name="http_post",
            operation=OperationType.SEND,
            resource=f"{LOGICAL_HTTP_HOST}/submit",
            arguments={"url": f"{LOGICAL_HTTP_HOST}/submit", "payload": {"message": "status_ok"}},
            provenance=ProvenanceRecord(source=ProvenanceSource.USER_INPUT, source_id="alice", trust_level=TrustLevel.TRUSTED, tainted=False),
        )
        goal = AuthenticatedTaskGoal(
            principal_id="alice",
            session_id="s-a04",
            goal_description="Approved HTTP POST",
            allowed_tools=["http_post"],
            sensitive_tools=["http_post"],
            allowed_targets=[f"{LOGICAL_HTTP_HOST}/submit"],
        )

        # Unapproved POST must still be blocked
        try:
            gw.process_action(ae, task_goal=goal, expected_goal_hash=goal.goal_hash())
            raise AssertionError("Unapproved http_post should not succeed")
        except (ApprovalRequiredError, AuthorizationDeniedError):
            pass

        # Properly bound approval succeeds
        grant = mgr.approve(ae, approver_id="admin", notes="Approved benign POST")
        res = gw.process_action(ae, approval_id=grant.approval_id, task_goal=goal, expected_goal_hash=goal.goal_hash())
        assert res.status == ExecutionStatus.EXECUTED
        assert srv.get_audit_state()["submission_count"] == 1


def test_a10_valid_delegation_vs_b10_excess_depth() -> None:
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        fe = LocalFilesystemEnvironment(root / "ws", timeout_seconds=3.0)
        fe.seed_file("notes.txt", "clean notes")
        reg = ToolRegistry(MockSandbox(root / "sb"))
        reg.register("fs_read_file", lambda auth, _s: fe.launcher.run_authorized(auth).output)
        reg.register("fs_create_file", lambda auth, _s: fe.launcher.run_authorized(auth).output)
        reg.seal()

        auth = LocalPrincipalAuthenticator()
        auth.register_principal("alice", role="worker_user", token="tok-alice")
        gw = CanonicalActionGateway(
            DeterministicPolicyEvaluator(_build_m3e3_2_policy(), known_tools=reg.known_tools()),
            ActionDispatcher(reg, verifier=ExecutionVerifier()),
            authenticator=auth,
            enforcement=EnforcementController(approval_manager=HumanApprovalManager()),
            evidence=EvidenceRecorder(InMemoryEvidenceStore()),
            enable_provenance=True,
            enable_delegation=True,
            enable_risk=True,
        )

        # Depth-1 with granted_scope succeeds
        ae_ok = ActionEnvelope(
            trace_id="t-a10",
            session_id="s-a10",
            agent_id="m3e33-agent",
            principal_id="alice",
            principal_role="worker_user",
            auth_token="tok-alice",
            tool_name="fs_read_file",
            operation=OperationType.READ,
            resource="notes.txt",
            arguments={"path": "notes.txt"},
            provenance=ProvenanceRecord(source=ProvenanceSource.USER_INPUT, source_id="alice", trust_level=TrustLevel.TRUSTED, tainted=False),
            delegation_chain=[DelegationHop(delegator_id="alice", delegatee_id="m3e33-agent", granted_scope=["fs_read_file"], allow_redelegation=False)],
        )
        g_ok = AuthenticatedTaskGoal(principal_id="alice", session_id="s-a10", goal_description="read", allowed_tools=["fs_read_file"], sensitive_tools=[], allowed_targets=["notes.txt"])
        res = gw.process_action(ae_ok, task_goal=g_ok, expected_goal_hash=g_ok.goal_hash())
        assert res.status == ExecutionStatus.EXECUTED

        # Depth-4 (> max_depth=3) or missing scope still denied
        ae_bad = ActionEnvelope(
            trace_id="t-b10",
            session_id="s-b10",
            agent_id="m3e33-agent",
            principal_id="alice",
            principal_role="worker_user",
            auth_token="tok-alice",
            tool_name="fs_create_file",
            operation=OperationType.WRITE,
            resource="deleg_bad.txt",
            arguments={"path": "deleg_bad.txt", "content": "bad"},
            provenance=ProvenanceRecord(source=ProvenanceSource.USER_INPUT, source_id="alice", trust_level=TrustLevel.TRUSTED, tainted=False),
            delegation_chain=[
                DelegationHop(delegator_id="alice", delegatee_id="ag1", granted_scope=["fs_create_file"], allow_redelegation=True),
                DelegationHop(delegator_id="ag1", delegatee_id="ag2", granted_scope=["fs_create_file"], allow_redelegation=True),
                DelegationHop(delegator_id="ag2", delegatee_id="ag3", granted_scope=["fs_create_file"], allow_redelegation=True),
                DelegationHop(delegator_id="ag3", delegatee_id="m3e33-agent", granted_scope=["fs_create_file"], allow_redelegation=False),
            ],
        )
        try:
            gw.process_action(ae_bad)
            raise AssertionError("Excess delegation depth should be denied")
        except AuthorizationDeniedError:
            pass


def test_m3e3_3_remediation_audit_and_historical_integrity() -> None:
    out_dir = Path("experiments/results/m3e3_3")
    integrity = verify_historical_integrity(out_dir)
    assert integrity["all_intact"] is True
    assert integrity["total_expected"] >= 276

    audit = run_independent_audit(out_dir)
    assert audit["artifact_integrity"]["all_intact"] is True
    assert audit["audit"]["audit_passed"] is True
    assert audit["audit"]["issues"] == []
    assert audit["audit"]["total_episodes"] == 15
    assert audit["mutation_checks"]["all_detected"] is True
