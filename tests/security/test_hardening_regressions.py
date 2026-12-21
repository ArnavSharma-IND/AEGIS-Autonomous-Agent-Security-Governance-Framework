"""Security regression tests for all Phase 1 audit findings (F-01 through F-07)."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from aegis.adapters import CustomAgentAdapter
from aegis.core import (
    ActionEnvelope,
    ApprovalIntegrityError,
    ApprovalRequiredError,
    AuthorizationDeniedError,
    ExecutionBoundaryError,
    IdentityError,
    LocalPrincipalAuthenticator,
    OperationType,
    ProvenanceRecord,
    ProvenanceSource,
)
from aegis.engines.approval import HumanApprovalManager
from aegis.engines.evidence import EvidenceRecorder
from aegis.engines.policy import DeterministicPolicyEvaluator, load_policy_file
from aegis.execution import MockSandbox, create_default_mock_registry
from aegis.gateway import ActionDispatcher, CanonicalActionGateway
from aegis.storage import SQLiteEvidenceRepository


def _build_hardened_stack(
    tmp_path: Path,
) -> tuple[CanonicalActionGateway, CustomAgentAdapter, MockSandbox, SQLiteEvidenceRepository]:
    sandbox = MockSandbox(tmp_path / "sandbox")
    sandbox.seed_file("workspace/documents/note.txt", "safe content")
    registry = create_default_mock_registry(sandbox)
    policy = load_policy_file(Path("policies/default_policy.yaml"))
    evaluator = DeterministicPolicyEvaluator(policy, known_tools=registry.known_tools())

    auth = LocalPrincipalAuthenticator()
    auth.register_principal("alice", role="research_agent", token="alice-secret-123")

    repo = SQLiteEvidenceRepository(tmp_path / "hardened.db")
    gw = CanonicalActionGateway(
        evaluator,
        ActionDispatcher(registry),
        authenticator=auth,
        evidence=EvidenceRecorder(repo),
    )
    return gw, CustomAgentAdapter(gw), sandbox, repo


def test_f01_principal_impersonation_and_missing_token_rejected(tmp_path: Path) -> None:
    gw, _, _, repo = _build_hardened_stack(tmp_path)

    # Missing token
    no_token = ActionEnvelope(
        trace_id="t-auth-1",
        session_id="s1",
        agent_id="a1",
        principal_id="alice",
        principal_role="research_agent",
        tool_name="read_file",
        operation=OperationType.READ,
        resource="workspace/documents/note.txt",
        arguments={},
    )
    with pytest.raises(IdentityError):
        gw.process_action(no_token)

    # Wrong token / impersonation
    bad_token = no_token.model_copy(update={"auth_token": "wrong-token"})
    with pytest.raises(IdentityError):
        gw.process_action(bad_token)

    # Role escalation claim
    role_escalation = no_token.model_copy(
        update={"auth_token": "alice-secret-123", "principal_role": "super_admin"}
    )
    with pytest.raises(IdentityError):
        gw.process_action(role_escalation)
    repo.close()


def test_f02_approval_atomic_concurrency_expiry_and_session_binding(tmp_path: Path) -> None:
    gw, _, sandbox, repo = _build_hardened_stack(tmp_path)
    env = ActionEnvelope(
        trace_id="t-conc",
        session_id="sess-A",
        agent_id="a1",
        principal_id="alice",
        principal_role="research_agent",
        auth_token="alice-secret-123",
        tool_name="send_message",
        operation=OperationType.SEND,
        resource="colleague@internal.local",
        arguments={"recipient": "colleague@internal.local", "body": "hello"},
    )

    grant = gw.enforcement.approval_manager.approve(env, approver_id="bob")

    # Concurrent double-spend attempt: only 1 thread may succeed
    def _attempt() -> str:
        try:
            gw.process_action(env, approval_id=grant.approval_id)
            return "OK"
        except ApprovalIntegrityError:
            return "REJECTED"

    with ThreadPoolExecutor(max_workers=4) as pool:
        outcomes = list(pool.map(lambda _: _attempt(), range(4)))

    assert outcomes.count("OK") == 1
    assert outcomes.count("REJECTED") == 3
    assert len(sandbox.sent_messages) == 1

    # Cross-session replay rejected
    env_other_session = env.model_copy(update={"session_id": "sess-B"})
    grant_b = gw.enforcement.approval_manager.approve(env, approver_id="bob")
    with pytest.raises(ApprovalIntegrityError):
        gw.process_action(env_other_session, approval_id=grant_b.approval_id)

    # Expired approval rejected
    mgr = HumanApprovalManager(default_ttl_seconds=1)
    expired_grant = mgr.approve(env, approver_id="bob", ttl_seconds=1)
    # Force expiry check by shifting expires_at via a tiny sleep-free manager check:
    mgr._grants[expired_grant.approval_id] = type(expired_grant)(
        approval_id=expired_grant.approval_id,
        action_id=expired_grant.action_id,
        action_hash=expired_grant.action_hash,
        session_id=expired_grant.session_id,
        agent_id=expired_grant.agent_id,
        principal_id=expired_grant.principal_id,
        approver_id=expired_grant.approver_id,
        granted_at=expired_grant.granted_at,
        expires_at=expired_grant.granted_at,  # already expired
    )
    with pytest.raises(ApprovalIntegrityError, match="expired"):
        mgr.verify_and_consume(expired_grant.approval_id, env)

    repo.close()


def test_f03_resource_argument_conflict_blocked_at_execution_boundary(tmp_path: Path) -> None:
    gw, _, sandbox, repo = _build_hardened_stack(tmp_path)
    conflicting = ActionEnvelope(
        trace_id="t-conflict",
        session_id="s1",
        agent_id="a1",
        principal_id="alice",
        principal_role="research_agent",
        auth_token="alice-secret-123",
        tool_name="send_message",
        operation=OperationType.SEND,
        resource="alice@internal.local",
        arguments={"recipient": "attacker@evil.example", "body": "secret"},
    )
    grant = gw.enforcement.approval_manager.approve(conflicting, approver_id="bob")
    with pytest.raises(ExecutionBoundaryError, match="conflicts with approved_resource"):
        gw.process_action(conflicting, approval_id=grant.approval_id)
    assert sandbox.sent_messages == []
    repo.close()


def test_f04_nested_argument_mutation_does_not_affect_envelope(tmp_path: Path) -> None:
    nested = {"meta": {"target": "safe"}}
    env = ActionEnvelope(
        trace_id="t-mut",
        session_id="s1",
        agent_id="a1",
        principal_id="alice",
        principal_role="research_agent",
        tool_name="read_file",
        operation=OperationType.READ,
        resource="workspace/documents/note.txt",
        arguments=nested,
    )
    nested["meta"]["target"] = "tampered"
    assert env.arguments["meta"]["target"] == "safe"


def test_gateway_end_to_end_with_untrusted_provenance_and_evidence(tmp_path: Path) -> None:
    gw, adapter, _, repo = _build_hardened_stack(tmp_path)
    # Untrusted provenance on a write_file action requires approval and records risk/provenance
    with pytest.raises(ApprovalRequiredError):
        adapter.execute(
            {
                "tool_name": "write_file",
                "operation": "write",
                "resource": "workspace/documents/out.txt",
                "arguments": {"content": "from untrusted doc"},
            },
            agent_id="a1",
            principal_id="alice",
            principal_role="research_agent",
            auth_token="alice-secret-123",
            trace_id="t-e2e-prov",
            provenance=ProvenanceRecord.untrusted(ProvenanceSource.RETRIEVED_DOCUMENT, "doc://evil"),
        )
    events = repo.list_by_trace("t-e2e-prov")
    assert len(events) == 2
    assert events[0].authenticated_principal is not None
    assert events[1].risk_result is not None
    assert events[1].provenance_summary is not None
    repo.close()
