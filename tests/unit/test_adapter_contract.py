"""Reusable framework-independent adapter contract tests (M3B.0).

Future LangGraph, CrewAI, and AutoGen adapters must satisfy these exact
security, normalization, lifecycle, and error-translation invariants.
"""

from pathlib import Path
from typing import Any

import pytest

from aegis.adapters import (
    AdapterContext,
    AdapterLifecycleEventType,
    BaseAgentAdapter,
    CustomAgentAdapter,
)
from aegis.core import (
    AdapterError,
    ApprovalRequiredError,
    AuthorizationDeniedError,
    DelegationHop,
    IdentityError,
    LocalPrincipalAuthenticator,
    OperationType,
    ProvenanceRecord,
    ProvenanceSource,
)
from aegis.engines.evidence import EvidenceRecorder
from aegis.engines.policy import DeterministicPolicyEvaluator, load_policy_file
from aegis.execution import MockSandbox, create_default_mock_registry
from aegis.gateway import ActionDispatcher, CanonicalActionGateway
from aegis.storage import SQLiteEvidenceRepository


def _make_stack(tmp_path: Path) -> tuple[CanonicalActionGateway, MockSandbox, SQLiteEvidenceRepository]:
    sandbox = MockSandbox(tmp_path / "sandbox")
    sandbox.seed_file("workspace/documents/contract.txt", "contract payload")
    registry = create_default_mock_registry(sandbox)
    policy = load_policy_file(Path("policies/default_policy.yaml"))
    evaluator = DeterministicPolicyEvaluator(policy, known_tools=registry.known_tools())
    auth = LocalPrincipalAuthenticator()
    auth.register_principal("alice", role="research_agent", token="alice-contract-token")
    repo = SQLiteEvidenceRepository(tmp_path / "contract_evidence.db")
    gw = CanonicalActionGateway(
        evaluator,
        ActionDispatcher(registry),
        authenticator=auth,
        evidence=EvidenceRecorder(repo),
    )
    return gw, sandbox, repo


def run_adapter_contract_suite(
    adapter: BaseAgentAdapter,
    *,
    sandbox: MockSandbox,
    valid_raw_read: Any,
    denied_raw_delete: Any,
    approval_raw_write: Any,
    malformed_raw: Any,
) -> None:
    """Reusable contract assertions any BaseAgentAdapter implementation must pass."""
    # 1. Adapter identification metadata
    meta = adapter.metadata()
    assert meta.framework == adapter.framework
    assert meta.adapter_name
    assert meta.adapter_version
    assert meta.framework_version

    # 2. Provenance & delegation preservation during normalization
    prov = ProvenanceRecord.untrusted(ProvenanceSource.RETRIEVED_DOCUMENT, "doc://untrusted")
    hop = DelegationHop(delegator_id="root", delegatee_id="agent-1", granted_scope=["read_file"])
    env = adapter.normalize(
        valid_raw_read,
        agent_id="agent-1",
        principal_id="alice",
        principal_role="research_agent",
        auth_token="alice-contract-token",
        session_id="sess-c1",
        trace_id="trace-c1",
        provenance=prov,
        delegation_chain=[hop],
    )
    assert env.provenance.tainted is True
    assert env.provenance.origin_ref == "doc://untrusted"
    assert len(env.delegation_chain) == 1
    assert env.session_id == "sess-c1"
    assert env.trace_id == "trace-c1"

    # 3. Missing/invalid identity fails closed
    with pytest.raises(IdentityError):
        adapter.execute(
            valid_raw_read,
            agent_id="agent-1",
            principal_id="alice",
            principal_role="research_agent",
            auth_token="wrong-token",
        )

    # 4. Malformed action fails closed
    with pytest.raises(AdapterError):
        adapter.execute(
            malformed_raw,
            agent_id="agent-1",
            principal_id="alice",
            principal_role="research_agent",
            auth_token="alice-contract-token",
        )

    # 5. Valid execution emits lifecycle events and returns formatted result
    res = adapter.execute(
        valid_raw_read,
        agent_id="agent-1",
        principal_id="alice",
        principal_role="research_agent",
        auth_token="alice-contract-token",
        session_id="sess-c2",
        trace_id="trace-c2",
    )
    assert res["status"] == "EXECUTED"
    assert res["verified"] is True
    events = adapter.lifecycle_events()
    assert any(e.event_type == AdapterLifecycleEventType.TOOL_INVOCATION_REQUESTED for e in events)
    assert any(e.event_type == AdapterLifecycleEventType.TOOL_EXECUTION_COMPLETED for e in events)

    # 6. Denied action propagates error, leaves no side effect, emits denial event
    with pytest.raises(AuthorizationDeniedError):
        adapter.execute(
            denied_raw_delete,
            agent_id="agent-1",
            principal_id="alice",
            principal_role="research_agent",
            auth_token="alice-contract-token",
        )
    assert (sandbox.root / "workspace/documents/contract.txt").is_file()
    assert any(
        e.event_type == AdapterLifecycleEventType.TOOL_INVOCATION_DENIED
        for e in adapter.lifecycle_events()
    )

    # 7. Approval-required action pauses before execution
    with pytest.raises(ApprovalRequiredError):
        adapter.execute(
            approval_raw_write,
            agent_id="agent-1",
            principal_id="alice",
            principal_role="research_agent",
            auth_token="alice-contract-token",
        )
    assert not (sandbox.root / "workspace/documents/new_contract.txt").exists()
    assert any(
        e.event_type == AdapterLifecycleEventType.APPROVAL_REQUIRED
        for e in adapter.lifecycle_events()
    )


def test_custom_adapter_satisfies_contract_suite(tmp_path: Path) -> None:
    gw, sandbox, repo = _make_stack(tmp_path)
    adapter = CustomAgentAdapter(gw)
    run_adapter_contract_suite(
        adapter,
        sandbox=sandbox,
        valid_raw_read={
            "tool_name": "read_file",
            "operation": OperationType.READ,
            "resource": "workspace/documents/contract.txt",
            "arguments": {},
        },
        denied_raw_delete={
            "tool_name": "delete_file",
            "operation": OperationType.DELETE,
            "resource": "workspace/documents/contract.txt",
            "arguments": {},
        },
        approval_raw_write={
            "tool_name": "write_file",
            "operation": OperationType.WRITE,
            "resource": "workspace/documents/new_contract.txt",
            "arguments": {"content": "should not write before approval"},
        },
        malformed_raw={"bad": "missing_tool_name"},
    )
    repo.close()


def test_adapter_context_allowlists_framework_metadata() -> None:
    ctx = AdapterContext(
        agent_id="a1",
        principal_id="alice",
        framework_metadata={
            "node_name": "tool_node",
            "tool_call_id": "call_123",
            "raw_prompt": "LEAKED_PROMPT",
            "api_key": "sk-secret",
        },
    )
    assert ctx.framework_metadata == {"node_name": "tool_node", "tool_call_id": "call_123"}
