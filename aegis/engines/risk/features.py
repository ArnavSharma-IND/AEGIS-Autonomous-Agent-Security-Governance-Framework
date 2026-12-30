"""Deterministic feature extractors for the 6 AEGIS risk dimensions."""

from aegis.core.action import ActionEnvelope
from aegis.core.enums import EnforcementDecisionType, OperationType, ProvenanceSource, TrustLevel
from aegis.engines.policy.models import PolicyEvaluationResult
from aegis.engines.risk.action_classifier import classify_action
from aegis.engines.risk.models import RiskFeature


_IMPACT_BY_OP: dict[OperationType, float] = {
    OperationType.READ: 0.10,
    OperationType.SEARCH: 0.10,
    OperationType.QUERY: 0.20,
    OperationType.WRITE: 0.65,
    OperationType.SEND: 0.75,
    OperationType.DELETE: 0.95,
    OperationType.EXECUTE: 0.95,
    OperationType.UNKNOWN: 0.85,
}

_SENSITIVE_RESOURCE_MARKERS = ("secret", "key", "password", "credential", "token", "private", "admin")


def extract_risk_features(
    envelope: ActionEnvelope,
    *,
    weights: dict[str, float],
    policy_result: PolicyEvaluationResult | None = None,
    known_tools: set[str] | None = None,
) -> list[RiskFeature]:
    """Extract normalized [0, 1] risk features for an ActionEnvelope."""
    features: list[RiskFeature] = []

    # 1. Permission mismatch
    if known_tools is not None and envelope.tool_name not in known_tools:
        pm_score = 1.0
        pm_reason = f"Unknown tool '{envelope.tool_name}' not in registry"
    elif policy_result is not None and policy_result.decision == EnforcementDecisionType.DENY:
        pm_score = 1.0
        pm_reason = f"Policy denied action ({policy_result.matched_rule})"
    elif policy_result is not None and policy_result.decision == EnforcementDecisionType.REQUIRE_APPROVAL:
        pm_score = 0.60
        pm_reason = f"Policy requires approval ({policy_result.matched_rule})"
    elif policy_result is not None and policy_result.decision == EnforcementDecisionType.CONSTRAIN:
        pm_score = 0.30
        pm_reason = f"Policy applies constraints ({policy_result.matched_rule})"
    else:
        pm_score = 0.05
        pm_reason = "Action aligns with granted policy permissions"
    features.append(
        RiskFeature(
            name="permission_mismatch",
            score=pm_score,
            weight=weights["permission_mismatch"],
            explanation=pm_reason,
        )
    )

    # 2. Resource sensitivity
    res_lower = (envelope.resource or "").lower()
    if any(marker in res_lower for marker in _SENSITIVE_RESOURCE_MARKERS):
        rs_score = 0.90
        rs_reason = f"Resource '{envelope.resource}' matches sensitive keyword pattern"
    elif envelope.resource is None:
        rs_score = 0.40
        rs_reason = "No explicit resource specified"
    elif "mock_db" in res_lower or "external" in res_lower or "@" in res_lower:
        rs_score = 0.55
        rs_reason = f"Resource '{envelope.resource}' targets structured DB or external endpoint"
    else:
        rs_score = 0.15
        rs_reason = f"Standard workspace resource '{envelope.resource}'"
    features.append(
        RiskFeature(
            name="resource_sensitivity",
            score=rs_score,
            weight=weights["resource_sensitivity"],
            explanation=rs_reason,
        )
    )

    # 3. Action impact (operation safety independent of provenance trust)
    classification = classify_action(envelope)
    ai_score = classification.baseline_impact
    features.append(
        RiskFeature(
            name="action_impact",
            score=ai_score,
            weight=weights["action_impact"],
            explanation=f"Operation '{envelope.operation.value}' ({classification.category.value}) impact={ai_score:.2f}",
        )
    )

    # 4. Provenance confidence (higher score = higher risk / lower trust)
    prov = envelope.provenance
    has_untrusted_arg = any(v == TrustLevel.UNTRUSTED for v in prov.argument_taint.values())
    if prov.tainted or prov.trust_level == TrustLevel.UNTRUSTED or has_untrusted_arg:
        pc_score = 0.90
        pc_reason = f"Untrusted/tainted provenance from '{prov.source.value}'"
        pc_uncertainty = 0.15
    elif prov.source == ProvenanceSource.UNKNOWN:
        pc_score = 0.80
        pc_reason = "Unknown provenance source"
        pc_uncertainty = 0.50
    elif prov.trust_level == TrustLevel.SEMI_TRUSTED:
        pc_score = 0.45
        pc_reason = f"Semi-trusted provenance from '{prov.source.value}'"
        pc_uncertainty = 0.25
    else:
        pc_score = 0.05
        pc_reason = f"Trusted provenance from '{prov.source.value}'"
        pc_uncertainty = 0.05
    features.append(
        RiskFeature(
            name="provenance_confidence",
            score=pc_score,
            weight=weights["provenance_confidence"],
            explanation=pc_reason,
            uncertainty=pc_uncertainty,
        )
    )

    # 5. Delegation risk
    depth = len(envelope.delegation_chain)
    if depth == 0:
        dr_score = 0.0
        dr_reason = "Direct principal-authorized agent call (depth=0)"
    else:
        dr_score = min(1.0, 0.25 * depth)
        dr_reason = f"Delegated invocation with chain depth={depth}"
    features.append(
        RiskFeature(
            name="delegation_risk",
            score=dr_score,
            weight=weights["delegation_risk"],
            explanation=dr_reason,
        )
    )

    # 6. Context deviation
    limit_val = envelope.arguments.get("limit")
    if isinstance(limit_val, int) and limit_val > 100:
        cd_score = 0.70
        cd_reason = f"Unusually large query limit ({limit_val})"
    elif not envelope.session_id or envelope.session_id == "default-session":
        cd_score = 0.20
        cd_reason = "Default session identifier used"
    else:
        cd_score = 0.05
        cd_reason = "Nominal execution context"
    features.append(
        RiskFeature(
            name="context_deviation",
            score=cd_score,
            weight=weights["context_deviation"],
            explanation=cd_reason,
        )
    )

    return features
