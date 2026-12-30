"""Unit tests for mock tool execution and append-only evidence recording (Group E & F)."""

from pathlib import Path

import pytest

from aegis.core import (
    ActionEnvelope,
    AuthorizedAction,
    EnforcementDecisionType,
    ExecutionBoundaryError,
    ExecutionStatus,
    OperationType,
    PolicyConstraint,
)
from aegis.engines.evidence import EvidenceRecorder, EvidenceStage
from aegis.engines.policy import PolicyEvaluationResult
from aegis.execution import ExecutionVerifier, MockSandbox, create_default_mock_registry
from aegis.storage import SQLiteEvidenceRepository


def test_mock_tools_and_constraints(tmp_path: Path) -> None:
    sandbox = MockSandbox(tmp_path)
    sandbox.seed_file("workspace/documents/a.txt", "Agentic security notes")
    registry = create_default_mock_registry(sandbox)

    # Read file
    auth_read = AuthorizedAction(
        action_id="a1",
        trace_id="t1",
        action_hash="h1",
        decision=EnforcementDecisionType.ALLOW,
        approved_tool_name="read_file",
        approved_operation=OperationType.READ,
        approved_resource="workspace/documents/a.txt",
        approved_arguments={},
        policy_id="p1",
        reason="ok",
    )
    executed, content = registry.execute(auth_read)
    assert content == "Agentic security notes"
    verified, _ = ExecutionVerifier().verify(auth_read, executed, content)
    assert verified is True

    # Query database with max_records=2 constraint
    auth_db = AuthorizedAction(
        action_id="a2",
        trace_id="t1",
        action_hash="h2",
        decision=EnforcementDecisionType.CONSTRAIN,
        approved_tool_name="query_database",
        approved_operation=OperationType.QUERY,
        approved_resource="mock_db/research_papers",
        approved_arguments={"limit": 10},
        constraints=PolicyConstraint(max_records=2, read_only=True),
        policy_id="p1",
        reason="constrained",
    )
    _, rows = registry.execute(auth_db)
    assert len(rows) == 2

    # Sandbox escape rejected at execution layer too
    with pytest.raises(ExecutionBoundaryError):
        sandbox.resolve_safe_path("../../etc/passwd")


def test_sqlite_evidence_repository_separates_stages(tmp_path: Path) -> None:
    db_path = tmp_path / "evidence.db"
    repo = SQLiteEvidenceRepository(db_path)
    recorder = EvidenceRecorder(repo)

    env = ActionEnvelope(
        trace_id="trace-99",
        session_id="sess-99",
        agent_id="agent-1",
        principal_id="alice",
        principal_role="research_agent",
        tool_name="read_file",
        operation=OperationType.READ,
        resource="workspace/documents/a.txt",
        arguments={"path": "workspace/documents/a.txt"},
    )
    policy_res = PolicyEvaluationResult(
        decision=EnforcementDecisionType.ALLOW,
        policy_id="file_access_basic",
        reason="ok",
    )
    auth = AuthorizedAction(
        action_id=env.action_id,
        trace_id=env.trace_id,
        action_hash=env.canonical_hash(),
        decision=EnforcementDecisionType.ALLOW,
        approved_tool_name=env.tool_name,
        approved_operation=env.operation,
        approved_resource=env.resource,
        approved_arguments=env.arguments,
        policy_id="file_access_basic",
        reason="ok",
    )

    recorder.record_requested(env)
    recorder.record_decision(env, policy_res, authorized=auth, status=ExecutionStatus.AUTHORIZED)

    records = repo.list_by_action(env.action_id)
    assert [r.stage for r in records] == [EvidenceStage.REQUESTED, EvidenceStage.DECISION]
    assert records[0].execution_status == ExecutionStatus.PENDING.value
    assert records[1].execution_status == ExecutionStatus.AUTHORIZED.value
    repo.close()
