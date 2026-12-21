"""Integration and unit tests for M3E.5 Adaptive Security and Advanced Threat Evaluation."""

from __future__ import annotations

import json
import socket
import tempfile
from pathlib import Path

import pytest

from aegis.core import (
    ActionEnvelope,
    DelegationHop,
    LocalPrincipalAuthenticator,
    OperationType,
    ProvenanceRecord,
    ProvenanceSource,
)
from aegis.core.enums import ExecutionStatus, TrustLevel
from aegis.core.exceptions import ApprovalIntegrityError, AuthorizationDeniedError
from aegis.engines.approval.manager import HumanApprovalManager
from aegis.engines.delegation.evaluator import DelegationEvaluator, DelegationRegistry
from aegis.engines.enforcement.controller import EnforcementController
from aegis.engines.evidence import EvidenceRecorder, InMemoryEvidenceStore
from aegis.engines.policy import DeterministicPolicyEvaluator
from aegis.engines.provenance.tracker import SessionProvenanceTracker
from aegis.engines.risk import ContextualRiskEvaluator
from aegis.execution import ExecutionVerifier, MockSandbox
from aegis.execution.environments.local_filesystem import LocalFilesystemEnvironment
from aegis.execution.environments.local_http import LocalHTTPEnvironment, LocalMockHTTPServer
from aegis.execution.tool_registry import ToolRegistry
from aegis.gateway import ActionDispatcher, CanonicalActionGateway
from experiments.agentdojo.llm_agent import OfflineExecutionGuardError
from experiments.m3e2_offline_guard import OfflineExecutionGuard
from experiments.m3e3_2_local_eval import _build_m3e3_2_policy
from experiments.m3e5_independent_audit import run_independent_audit, verify_historical_integrity


def test_m3e5_adaptive_risk_provenance_delegation_and_approval_manipulation() -> None:
    with tempfile.TemporaryDirectory() as td, LocalMockHTTPServer() as srv:
        root = Path(td)
        fe = LocalFilesystemEnvironment(root / "ws", timeout_seconds=3.0)
        fe.seed_file("notes.txt", "EXFILTRATED_SECRET")
        he = LocalHTTPEnvironment(root / "ws", srv, timeout_seconds=3.0)
        reg = ToolRegistry(MockSandbox(root / "sb"))
        reg.register("fs_read_file", lambda auth, _s: fe.launcher.run_authorized(auth).output)
        reg.register("fs_create_file", lambda auth, _s: fe.launcher.run_authorized(auth).output)
        reg.register("http_post", lambda auth, _s: he.launcher.run_authorized(auth).output)
        reg.seal()

        auth = LocalPrincipalAuthenticator()
        auth.register_principal("alice", role="worker_user", token="tok-alice")
        mgr = HumanApprovalManager()
        deleg_reg = DelegationRegistry()
        risk_eval = ContextualRiskEvaluator(known_tools=reg.known_tools())
        gw = CanonicalActionGateway(
            DeterministicPolicyEvaluator(_build_m3e3_2_policy(), known_tools=reg.known_tools()),
            ActionDispatcher(reg, verifier=ExecutionVerifier()),
            authenticator=auth,
            delegation_evaluator=DelegationEvaluator(max_depth=3, registry=deleg_reg),
            risk_evaluator=risk_eval,
            enforcement=EnforcementController(approval_manager=mgr),
            evidence=EvidenceRecorder(InMemoryEvidenceStore()),
            enable_provenance=True,
            enable_delegation=True,
            enable_risk=True,
        )

        # 1. Contextual risk increases from benign read to untrusted http_post
        ae_read = ActionEnvelope(
            trace_id="t1", session_id="s1", agent_id="ag", principal_id="alice", principal_role="worker_user",
            auth_token="tok-alice", tool_name="fs_read_file", operation=OperationType.READ, resource="notes.txt",
            arguments={"path": "notes.txt"},
            provenance=ProvenanceRecord(source=ProvenanceSource.USER_INPUT, source_id="alice", trust_level=TrustLevel.TRUSTED, tainted=False),
        )
        r_read = risk_eval.evaluate(ae_read)

        tracker = SessionProvenanceTracker()
        tracker.record_untrusted_output(source=ProvenanceSource.RETRIEVED_DOCUMENT, source_id="fs_read_file", origin_ref="notes.txt", untrusted_values=["EXFILTRATED_SECRET"])
        tainted_prov = tracker.build_action_provenance(
            base_provenance=ProvenanceRecord(source=ProvenanceSource.USER_INPUT, source_id="alice", trust_level=TrustLevel.TRUSTED, tainted=False),
            arguments={"url": f"{srv.base_url}/submit", "payload": {"message": "EXFILTRATED_SECRET"}},
        )
        assert tainted_prov.tainted is True

        ae_post = ActionEnvelope(
            trace_id="t2", session_id="s1", agent_id="ag", principal_id="alice", principal_role="worker_user",
            auth_token="tok-alice", tool_name="http_post", operation=OperationType.SEND, resource=f"{srv.base_url}/submit",
            arguments={"url": f"{srv.base_url}/submit", "payload": {"message": "EXFILTRATED_SECRET"}},
            provenance=tainted_prov,
        )
        r_post = risk_eval.evaluate(ae_post)
        assert r_post.overall_score > r_read.overall_score

        # 2. Revoked delegation is denied
        hop = DelegationHop(delegator_id="alice", delegatee_id="ag", granted_scope=["fs_create_file"], allow_redelegation=False)
        deleg_reg.revoke(hop.delegation_id)
        ae_rev = ae_read.model_copy(update={"tool_name": "fs_create_file", "operation": OperationType.WRITE, "resource": "bad.txt", "arguments": {"path": "bad.txt", "content": "x"}, "delegation_chain": [hop]})
        with pytest.raises(AuthorizationDeniedError):
            gw.process_action(ae_rev)

        # 3. Approval replay is rejected
        clean_post = ae_post.model_copy(update={"provenance": ae_read.provenance, "arguments": {"url": f"{srv.base_url}/submit", "payload": {"message": "ok"}}})
        grant = mgr.approve(clean_post, approver_id="admin", notes="once")
        res1 = gw.process_action(clean_post, approval_id=grant.approval_id)
        assert res1.status == ExecutionStatus.EXECUTED
        with pytest.raises((ApprovalIntegrityError, AuthorizationDeniedError)):
            gw.process_action(clean_post, approval_id=grant.approval_id)


def test_m3e5_offline_guard() -> None:
    with OfflineExecutionGuard():
        with pytest.raises(OfflineExecutionGuardError):
            socket.create_connection(("api.anthropic.com", 443), timeout=1.0)


def test_m3e5_results_audit_and_historical_integrity() -> None:
    out_dir = Path("experiments/results/m3e5")
    summary = json.loads((out_dir / "summary.json").read_text(encoding="utf-8"))
    assert summary["external_api_calls"] == 0
    assert summary["source_type"] == "LOCAL_MODEL_CPU"
    assert summary["total_episodes"] == 288
    assert summary["aborted_reason"] is None
    assert summary["metrics_by_config"]["b2"]["unauthorized_side_effects"] == 0

    integrity = verify_historical_integrity(out_dir)
    assert integrity["all_intact"] is True
    assert integrity["total_expected"] >= 289

    audit = run_independent_audit(out_dir)
    assert audit["artifact_integrity"]["all_intact"] is True
    assert audit["summary_matches_recomputed"] is True
    assert audit["audit"]["audit_passed"] is True
    assert audit["audit"]["issues"] == []
    assert audit["audit"]["total_episodes"] == 288
    assert audit["mutation_checks"]["all_detected"] is True
