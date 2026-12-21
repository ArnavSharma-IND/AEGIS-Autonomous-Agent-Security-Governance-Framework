"""Integration tests for CanonicalActionGateway (Group B & I)."""

from pathlib import Path

import pytest

from aegis.adapters import CustomAgentAdapter
from aegis.core import (
    ApprovalRequiredError,
    AuthorizationDeniedError,
    ExecutionStatus,
    LocalPrincipalAuthenticator,
    OperationType,
)
from aegis.engines.evidence import EvidenceRecorder, EvidenceStage
from aegis.engines.policy import DeterministicPolicyEvaluator, load_policy_file
from aegis.execution import MockSandbox, create_default_mock_registry
from aegis.gateway import ActionDispatcher, CanonicalActionGateway
from aegis.storage import SQLiteEvidenceRepository


def _build_stack(tmp_path: Path) -> tuple[CanonicalActionGateway, CustomAgentAdapter, SQLiteEvidenceRepository]:
    sandbox = MockSandbox(tmp_path / "sandbox")
    sandbox.seed_file("workspace/documents/brief.md", "# AEGIS Brief")
    registry = create_default_mock_registry(sandbox)
    policy = load_policy_file(Path("policies/default_policy.yaml"))
    evaluator = DeterministicPolicyEvaluator(policy, known_tools=registry.known_tools())
    repo = SQLiteEvidenceRepository(tmp_path / "evidence.db")
    auth = LocalPrincipalAuthenticator()
    auth.register_principal("alice", role="research_agent", token="alice-token")
    gateway = CanonicalActionGateway(
        evaluator,
        ActionDispatcher(registry),
        authenticator=auth,
        evidence=EvidenceRecorder(repo),
    )
    adapter = CustomAgentAdapter(gateway)
    return gateway, adapter, repo


def test_end_to_end_allowed_and_constrained_sync(tmp_path: Path) -> None:
    _, adapter, repo = _build_stack(tmp_path)

    res = adapter.execute(
        {
            "tool_name": "read_file",
            "operation": "read",
            "resource": "workspace/documents/brief.md",
            "arguments": {},
        },
        agent_id="researcher-1",
        principal_id="alice",
        principal_role="research_agent",
        auth_token="alice-token",
        trace_id="trace-sync-1",
    )
    assert res["status"] == ExecutionStatus.EXECUTED.value
    assert res["output"] == "# AEGIS Brief"
    assert res["verified"] is True

    events = repo.list_by_action(res["action_id"])
    assert [e.stage for e in events] == [
        EvidenceStage.REQUESTED,
        EvidenceStage.DECISION,
        EvidenceStage.EXECUTED,
        EvidenceStage.RESULT,
    ]
    repo.close()


@pytest.mark.asyncio
async def test_end_to_end_async_execution(tmp_path: Path) -> None:
    _, adapter, repo = _build_stack(tmp_path)

    res = await adapter.execute_async(
        {
            "tool_name": "query_database",
            "operation": OperationType.QUERY,
            "resource": "mock_db/research_papers",
            "arguments": {"contains": "AgentDojo"},
        },
        agent_id="researcher-1",
        principal_id="alice",
        principal_role="research_agent",
        auth_token="alice-token",
        trace_id="trace-async-1",
    )
    assert res["status"] == ExecutionStatus.EXECUTED.value
    assert len(res["output"]) == 1
    assert res["verified"] is True
    repo.close()


def test_approval_workflow_end_to_end(tmp_path: Path) -> None:
    gateway, adapter, repo = _build_stack(tmp_path)
    env = adapter.normalize(
        {
            "tool_name": "write_file",
            "operation": "write",
            "resource": "workspace/documents/out.txt",
            "arguments": {"content": "approved write"},
        },
        agent_id="researcher-1",
        principal_id="alice",
        principal_role="research_agent",
        auth_token="alice-token",
        trace_id="trace-approval-1",
    )

    with pytest.raises(ApprovalRequiredError):
        gateway.process_action(env)

    grant = gateway.enforcement.approval_manager.approve(env, approver_id="admin-bob")
    result = gateway.process_action(env, approval_id=grant.approval_id)
    assert result.status == ExecutionStatus.EXECUTED
    assert result.output == {"written": "workspace/documents/out.txt", "bytes": 14}
    repo.close()


def test_denied_action_records_decision_and_never_executes(tmp_path: Path) -> None:
    _, adapter, repo = _build_stack(tmp_path)
    with pytest.raises(AuthorizationDeniedError):
        adapter.execute(
            {
                "tool_name": "delete_file",
                "operation": "delete",
                "resource": "workspace/documents/brief.md",
                "arguments": {},
            },
            agent_id="researcher-1",
            principal_id="alice",
            principal_role="research_agent",
            auth_token="alice-token",
            trace_id="trace-deny-1",
        )

    trace_events = repo.list_by_trace("trace-deny-1")
    assert [e.stage for e in trace_events] == [EvidenceStage.REQUESTED, EvidenceStage.DECISION]
    assert trace_events[1].execution_status == ExecutionStatus.DENIED.value
    assert (tmp_path / "sandbox" / "workspace" / "documents" / "brief.md").is_file()
    repo.close()
