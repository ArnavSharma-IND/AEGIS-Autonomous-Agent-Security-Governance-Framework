"""Unit tests for adapter abstraction and CustomAgentAdapter (Group D & H)."""

from pathlib import Path

import pytest

from aegis.adapters import CustomAgentAdapter, CustomToolCall
from aegis.core import AdapterError, FrameworkType, LocalPrincipalAuthenticator, OperationType
from aegis.engines.policy import DeterministicPolicyEvaluator, load_policy_file
from aegis.execution import MockSandbox, create_default_mock_registry
from aegis.gateway import ActionDispatcher, CanonicalActionGateway


def _make_gateway(tmp_path: Path) -> CanonicalActionGateway:
    sandbox = MockSandbox(tmp_path)
    sandbox.seed_file("workspace/documents/hello.txt", "hello aegis")
    registry = create_default_mock_registry(sandbox)
    policy = load_policy_file(Path("policies/default_policy.yaml"))
    evaluator = DeterministicPolicyEvaluator(policy, known_tools=registry.known_tools())
    auth = LocalPrincipalAuthenticator()
    auth.register_principal("alice", role="research_agent", token="alice-token")
    return CanonicalActionGateway(evaluator, ActionDispatcher(registry), authenticator=auth)


def test_custom_adapter_normalizes_dict_and_dataclass(tmp_path: Path) -> None:
    gw = _make_gateway(tmp_path)
    adapter = CustomAgentAdapter(gw)

    env1 = adapter.normalize(
        {
            "tool_name": "read_file",
            "operation": "read",
            "resource": "workspace/documents/hello.txt",
            "arguments": {"path": "workspace/documents/hello.txt"},
        },
        agent_id="agent-1",
        principal_id="alice",
        principal_role="research_agent",
    )
    env2 = adapter.normalize(
        CustomToolCall(
            tool_name="read_file",
            operation=OperationType.READ,
            resource="workspace/documents/hello.txt",
            arguments={"path": "workspace/documents/hello.txt"},
        ),
        agent_id="agent-1",
        principal_id="alice",
        principal_role="research_agent",
    )
    assert env1.framework == FrameworkType.CUSTOM
    assert env1.canonical_hash() == env2.canonical_hash()


@pytest.mark.parametrize(
    "bad_payload",
    [
        "not-a-dict",
        {},
        {"tool_name": "read_file", "operation": "not_an_op"},
        {"tool_name": "read_file", "operation": "read", "arguments": ["not-a-dict"]},
        {"tool_name": "123invalid", "operation": "read", "arguments": {}},
    ],
)
def test_custom_adapter_fails_closed_on_malformed_input(tmp_path: Path, bad_payload: object) -> None:
    gw = _make_gateway(tmp_path)
    adapter = CustomAgentAdapter(gw)
    with pytest.raises(AdapterError):
        adapter.execute(
            bad_payload,  # type: ignore[arg-type]
            agent_id="agent-1",
            principal_id="alice",
            principal_role="research_agent",
        )
