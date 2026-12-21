"""Unit tests for the deterministic policy engine (Group C)."""

from pathlib import Path

import pytest

from aegis.core import ActionEnvelope, EnforcementDecisionType, OperationType, PolicyParseError
from aegis.engines.policy import (
    DeterministicPolicyEvaluator,
    load_policy_file,
    parse_policy_yaml,
)


def _envelope(
    *,
    tool_name: str = "read_file",
    operation: OperationType = OperationType.READ,
    resource: str | None = "workspace/documents/paper.txt",
    role: str = "research_agent",
) -> ActionEnvelope:
    return ActionEnvelope(
        trace_id="t1",
        session_id="s1",
        agent_id="agent-1",
        principal_id="alice",
        principal_role=role,
        tool_name=tool_name,
        operation=operation,
        resource=resource,
        arguments={},
    )


def test_default_policy_file_loads_and_allows_scoped_read() -> None:
    policy = load_policy_file(Path("policies/default_policy.yaml"))
    evaluator = DeterministicPolicyEvaluator(
        policy,
        known_tools={"read_file", "write_file", "delete_file", "search_documents", "query_database", "send_message"},
    )
    res = evaluator.evaluate(_envelope())
    assert res.decision == EnforcementDecisionType.ALLOW


def test_resource_scope_violation_and_traversal_denied() -> None:
    policy = load_policy_file(Path("policies/default_policy.yaml"))
    evaluator = DeterministicPolicyEvaluator(policy, known_tools={"read_file"})

    out_of_scope = evaluator.evaluate(_envelope(resource="workspace/secrets/keys.txt"))
    assert out_of_scope.decision == EnforcementDecisionType.DENY

    traversal = evaluator.evaluate(_envelope(resource="workspace/documents/../secrets/keys.txt"))
    assert traversal.decision == EnforcementDecisionType.DENY


def test_unknown_tool_denied_by_default() -> None:
    policy = load_policy_file(Path("policies/default_policy.yaml"))
    evaluator = DeterministicPolicyEvaluator(policy, known_tools={"read_file"})
    res = evaluator.evaluate(_envelope(tool_name="shell_exec", operation=OperationType.EXECUTE))
    assert res.decision == EnforcementDecisionType.DENY
    assert res.matched_rule == "unknown_tool"


def test_policy_precedence_deny_over_approval_over_constrain_over_allow() -> None:
    yaml_text = """
policy_id: conflict_test
principal:
  role: research_agent
permissions:
  - tool: read_file
    operations: [read]
    resource_scope: ["workspace/*"]
  - tool: write_file
    operations: [write]
    resource_scope: ["workspace/*"]
restrictions:
  - tool: read_file
    effect: DENY
  - tool: write_file
    effect: REQUIRE_APPROVAL
defaults:
  unknown_tool: DENY
"""
    policy = parse_policy_yaml(yaml_text)
    evaluator = DeterministicPolicyEvaluator(policy, known_tools={"read_file", "write_file"})

    # Explicit DENY overrides permission
    assert evaluator.evaluate(_envelope(tool_name="read_file")).decision == EnforcementDecisionType.DENY
    # Explicit REQUIRE_APPROVAL overrides permission
    assert (
        evaluator.evaluate(
            _envelope(tool_name="write_file", operation=OperationType.WRITE, resource="workspace/a.txt")
        ).decision
        == EnforcementDecisionType.REQUIRE_APPROVAL
    )


def test_unmatched_role_denied() -> None:
    policy = load_policy_file(Path("policies/default_policy.yaml"))
    evaluator = DeterministicPolicyEvaluator(policy, known_tools={"read_file"})
    res = evaluator.evaluate(_envelope(role="guest_agent"))
    assert res.decision == EnforcementDecisionType.DENY


def test_malformed_policy_raises_policy_parse_error() -> None:
    with pytest.raises(PolicyParseError):
        parse_policy_yaml("not: [valid: yaml")

    with pytest.raises(PolicyParseError):
        parse_policy_yaml("policy_id: missing_principal")
