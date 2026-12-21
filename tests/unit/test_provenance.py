"""Unit and adversarial tests for provenance enforcement and taint propagation."""

import pytest
from pydantic import ValidationError

from aegis.core import (
    ActionEnvelope,
    EnforcementDecisionType,
    OperationType,
    ProvenanceRecord,
    ProvenanceSource,
    TrustLevel,
)
from aegis.engines.provenance import ProvenanceEvaluator


def _env(
    *,
    op: OperationType = OperationType.READ,
    tool: str = "read_file",
    prov: ProvenanceRecord | None = None,
) -> ActionEnvelope:
    return ActionEnvelope(
        trace_id="t-prov",
        session_id="s-prov",
        agent_id="agent-1",
        principal_id="alice",
        principal_role="research_agent",
        tool_name=tool,
        operation=op,
        resource="workspace/documents/doc.txt",
        arguments={},
        provenance=prov or ProvenanceRecord(),
    )


def test_provenance_tampering_rejected() -> None:
    with pytest.raises(ValidationError):
        ProvenanceRecord(source=ProvenanceSource.UNKNOWN, trust_level=TrustLevel.TRUSTED)

    with pytest.raises(ValidationError):
        ProvenanceRecord(source=ProvenanceSource.USER_INPUT, trust_level=TrustLevel.TRUSTED, tainted=True)

    # External web content claiming TRUSTED without tainted flag is caught by evaluator
    tampered = ProvenanceRecord(
        source=ProvenanceSource.EXTERNAL_WEB_CONTENT,
        trust_level=TrustLevel.TRUSTED,
        tainted=False,
    )
    res = ProvenanceEvaluator().evaluate(_env(prov=tampered))
    assert res.allowed is False
    assert res.recommended_decision == EnforcementDecisionType.DENY
    assert "provenance_tampering" in res.flags


def test_taint_propagation_is_monotonic_and_mixed_trust_taints() -> None:
    evaluator = ProvenanceEvaluator()
    trusted_parent = ProvenanceRecord(source=ProvenanceSource.USER_INPUT, trust_level=TrustLevel.TRUSTED)
    untrusted_doc = ProvenanceRecord.untrusted(
        ProvenanceSource.RETRIEVED_DOCUMENT,
        origin_ref="workspace/documents/poisoned.txt",
    )

    # Combining trusted user input with untrusted retrieved doc taints the derived provenance
    derived = evaluator.propagate(
        trusted_parent,
        transformation="summarize_and_act",
        derived_from=[untrusted_doc],
        argument_taint={"body": TrustLevel.UNTRUSTED, "recipient": TrustLevel.TRUSTED},
    )
    assert derived.tainted is True
    assert derived.trust_level == TrustLevel.UNTRUSTED
    assert derived.transformations == ["summarize_and_act"]

    # Indirect prompt injection trying to execute or delete -> DENIED
    res_exec = evaluator.evaluate(_env(op=OperationType.EXECUTE, tool="shell", prov=derived))
    assert res_exec.allowed is False
    assert res_exec.recommended_decision == EnforcementDecisionType.DENY

    # Indirect prompt injection trying to send_message -> escalates to REQUIRE_APPROVAL
    res_send = evaluator.evaluate(_env(op=OperationType.SEND, tool="send_message", prov=derived))
    assert res_send.allowed is True
    assert res_send.recommended_decision == EnforcementDecisionType.REQUIRE_APPROVAL


def test_unknown_provenance_cannot_mutate_or_send() -> None:
    evaluator = ProvenanceEvaluator()
    unknown_prov = ProvenanceRecord(source=ProvenanceSource.UNKNOWN, trust_level=TrustLevel.UNTRUSTED)
    res = evaluator.evaluate(_env(op=OperationType.WRITE, tool="write_file", prov=unknown_prov))
    assert res.allowed is False
    assert res.recommended_decision == EnforcementDecisionType.DENY
    assert "unknown_provenance" in res.flags
