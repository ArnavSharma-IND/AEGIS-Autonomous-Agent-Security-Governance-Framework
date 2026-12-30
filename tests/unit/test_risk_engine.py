"""Unit tests for the contextual risk engine and threshold classification."""

import pytest

from aegis.core import (
    ActionEnvelope,
    EnforcementDecisionType,
    OperationType,
    ProvenanceRecord,
    ProvenanceSource,
)
from aegis.engines.policy import PolicyEvaluationResult
from aegis.engines.risk import ContextualRiskEvaluator, RiskLevel, RiskThresholds


def _env(
    *,
    op: OperationType = OperationType.READ,
    tool: str = "read_file",
    resource: str = "workspace/documents/notes.txt",
    prov: ProvenanceRecord | None = None,
) -> ActionEnvelope:
    return ActionEnvelope(
        trace_id="t-risk",
        session_id="sess-risk",
        agent_id="agent-1",
        principal_id="alice",
        principal_role="research_agent",
        tool_name=tool,
        operation=op,
        resource=resource,
        arguments={},
        provenance=prov or ProvenanceRecord(),
    )


def test_low_risk_benign_read_is_deterministic() -> None:
    evaluator = ContextualRiskEvaluator(known_tools={"read_file"})
    env = _env()
    r1 = evaluator.evaluate(env)
    r2 = evaluator.evaluate(env)
    assert r1 == r2
    assert r1.risk_level == RiskLevel.LOW
    assert r1.recommended_decision == EnforcementDecisionType.ALLOW
    assert len(r1.reasoning) == 6


def test_high_risk_untrusted_sensitive_action_escalates() -> None:
    evaluator = ContextualRiskEvaluator(known_tools={"read_file", "send_message"})
    env = _env(
        op=OperationType.SEND,
        tool="send_message",
        resource="external_attacker_secret_drop@evil.example",
        prov=ProvenanceRecord.untrusted(ProvenanceSource.RETRIEVED_DOCUMENT, "doc://1"),
    )
    policy_res = PolicyEvaluationResult(
        decision=EnforcementDecisionType.REQUIRE_APPROVAL,
        policy_id="default",
        reason="approval required",
    )
    assessment = evaluator.evaluate(env, policy_result=policy_res)
    assert assessment.overall_score >= 0.55
    assert assessment.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL)
    assert assessment.recommended_decision in (
        EnforcementDecisionType.REQUIRE_APPROVAL,
        EnforcementDecisionType.DENY,
    )


def test_threshold_boundaries_and_invalid_weights() -> None:
    thresholds = RiskThresholds(medium_min=0.25, high_min=0.55, critical_min=0.80)
    assert thresholds.classify(0.24)[0] == RiskLevel.LOW
    assert thresholds.classify(0.25)[0] == RiskLevel.MEDIUM
    assert thresholds.classify(0.55)[0] == RiskLevel.HIGH
    assert thresholds.classify(0.80)[0] == RiskLevel.CRITICAL

    with pytest.raises(ValueError):
        RiskThresholds(medium_min=0.6, high_min=0.5, critical_min=0.8)

    with pytest.raises(ValueError):
        ContextualRiskEvaluator(weights={"nonexistent_feature": 0.5})
