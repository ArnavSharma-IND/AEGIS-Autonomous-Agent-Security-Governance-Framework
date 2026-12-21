"""Unit tests for AEGIS core action, identity, and provenance models (Group A & H)."""

from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from aegis.core import (
    ActionEnvelope,
    AuthorizedAction,
    DelegationHop,
    EnforcementDecisionType,
    ExecutedAction,
    ExecutionResult,
    ExecutionStatus,
    FrameworkType,
    OperationType,
    ProvenanceRecord,
    ProvenanceSource,
    TrustLevel,
)


def _valid_envelope(**overrides: object) -> ActionEnvelope:
    base: dict[str, object] = {
        "trace_id": "trace-001",
        "session_id": "sess-001",
        "agent_id": "agent-researcher",
        "principal_id": "user-alice",
        "principal_role": "research_agent",
        "framework": FrameworkType.CUSTOM,
        "tool_name": "read_file",
        "operation": OperationType.READ,
        "resource": "workspace/documents/notes.txt",
        "arguments": {"path": "workspace/documents/notes.txt"},
    }
    base.update(overrides)
    return ActionEnvelope(**base)  # type: ignore[arg-type]


def test_valid_action_envelope_and_serialization() -> None:
    env = _valid_envelope()
    raw_json = env.model_dump_json()
    restored = ActionEnvelope.model_validate_json(raw_json)
    assert restored == env
    assert restored.canonical_hash() == env.canonical_hash()


@pytest.mark.parametrize("field", ["principal_id", "agent_id", "trace_id", "session_id"])
def test_missing_or_blank_identity_rejected(field: str) -> None:
    with pytest.raises(ValidationError):
        _valid_envelope(**{field: "   "})


@pytest.mark.parametrize("bad_tool", ["", "123tool", "read file", "../evil", "tool;rm -rf"])
def test_invalid_tool_names_rejected(bad_tool: str) -> None:
    with pytest.raises(ValidationError):
        _valid_envelope(tool_name=bad_tool)


def test_invalid_argument_structure_rejected() -> None:
    with pytest.raises(ValidationError):
        _valid_envelope(arguments={"bad": object()})

    with pytest.raises(ValidationError):
        _valid_envelope(arguments="not-a-dict")


def test_invalid_naive_timestamp_rejected() -> None:
    naive_dt = datetime(2026, 1, 1, 12, 0, 0)
    with pytest.raises(ValidationError):
        _valid_envelope(requested_at=naive_dt)

    with pytest.raises(ValidationError):
        _valid_envelope(requested_at="not-a-timestamp")


def test_invalid_provenance_rejected() -> None:
    with pytest.raises(ValidationError):
        ProvenanceRecord(source="invalid_source")  # type: ignore[arg-type]

    with pytest.raises(ValidationError):
        ProvenanceRecord(origin_ref="   ")

    untrusted = ProvenanceRecord.untrusted(ProvenanceSource.RETRIEVED_DOCUMENT, "doc://1")
    assert untrusted.tainted is True
    assert untrusted.trust_level == TrustLevel.UNTRUSTED


def test_malformed_delegation_chain_rejected() -> None:
    now = datetime.now(UTC)
    # Self-delegation
    with pytest.raises(ValidationError):
        _valid_envelope(
            delegation_chain=[
                DelegationHop(delegator_id="agent-researcher", delegatee_id="agent-researcher", issued_at=now)
            ]
        )

    # Disjoint chain
    with pytest.raises(ValidationError):
        _valid_envelope(
            delegation_chain=[
                DelegationHop(delegator_id="orchestrator", delegatee_id="worker-a", issued_at=now),
                DelegationHop(delegator_id="worker-b", delegatee_id="agent-researcher", issued_at=now),
            ]
        )

    # Does not terminate at agent_id
    with pytest.raises(ValidationError):
        _valid_envelope(
            delegation_chain=[
                DelegationHop(delegator_id="orchestrator", delegatee_id="other-agent", issued_at=now),
            ]
        )


def test_lifecycle_models_are_distinct_and_deny_cannot_be_authorized() -> None:
    env = _valid_envelope()
    with pytest.raises(ValidationError):
        AuthorizedAction(
            action_id=env.action_id,
            trace_id=env.trace_id,
            action_hash=env.canonical_hash(),
            decision=EnforcementDecisionType.DENY,
            approved_tool_name=env.tool_name,
            approved_operation=env.operation,
            policy_id="p1",
            reason="invalid",
        )

    auth = AuthorizedAction(
        action_id=env.action_id,
        trace_id=env.trace_id,
        action_hash=env.canonical_hash(),
        decision=EnforcementDecisionType.ALLOW,
        approved_tool_name=env.tool_name,
        approved_operation=env.operation,
        policy_id="p1",
        reason="ok",
    )
    executed = ExecutedAction(
        authorization_id=auth.authorization_id,
        action_id=env.action_id,
        trace_id=env.trace_id,
        tool_name=env.tool_name,
        executed_arguments=env.arguments,
    )
    result = ExecutionResult(
        execution_id=executed.execution_id,
        authorization_id=auth.authorization_id,
        action_id=env.action_id,
        trace_id=env.trace_id,
        status=ExecutionStatus.EXECUTED,
        output="hello",
        verified=True,
    )
    assert type(env) is not type(auth)
    assert type(auth) is not type(executed)
    assert type(executed) is not type(result)
