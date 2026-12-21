"""Deterministic rule-based policy evaluator for AEGIS.

Evaluation is 100% deterministic, requires no LLM, and always fails closed.
Precedence order:
1. Missing identity -> DENY
2. Unknown tool -> DENY
3. Principal role mismatch -> DENY
4. Explicit DENY restrictions
5. Explicit REQUIRE_APPROVAL restrictions
6. Explicit CONSTRAIN restrictions
7. Explicit permissions (with resource-scope & traversal checks)
8. Default DENY
"""

import fnmatch
import posixpath

from aegis.core.action import ActionEnvelope
from aegis.core.enums import EnforcementDecisionType, OperationType
from aegis.engines.policy.models import (
    PolicyDocument,
    PolicyEvaluationResult,
    PolicyPermission,
    PolicyRestriction,
)


def _normalize_resource(resource: str) -> str | None:
    """Normalize resource path and reject directory traversal attempts."""
    cleaned = resource.replace("\\", "/").strip()
    if not cleaned:
        return None
    # Reject explicit parent traversal segments before/after normalization
    parts = [p for p in cleaned.split("/") if p not in ("", ".")]
    if ".." in parts:
        return None
    normalized = posixpath.normpath(cleaned).lstrip("/")
    if normalized.startswith("..") or "/../" in normalized:
        return None
    return normalized


def _matches_scope(resource: str | None, scopes: list[str]) -> bool:
    """Check if resource matches at least one allowed glob scope without traversal."""
    if not scopes:
        return True
    if resource is None:
        return False
    normalized = _normalize_resource(resource)
    if normalized is None:
        return False
    for pattern in scopes:
        norm_pattern = pattern.replace("\\", "/").lstrip("/")
        if fnmatch.fnmatch(normalized, norm_pattern):
            return True
    return False


def _matches_operation(op: OperationType, allowed_ops: list[OperationType]) -> bool:
    if not allowed_ops:
        return True
    return op in allowed_ops


def _restriction_matches(envelope: ActionEnvelope, rule: PolicyRestriction) -> bool:
    if rule.tool != "*" and rule.tool != envelope.tool_name:
        return False
    if not _matches_operation(envelope.operation, rule.operations):
        return False
    if rule.resource_scope and not _matches_scope(envelope.resource, rule.resource_scope):
        return False
    return True


def _permission_matches(envelope: ActionEnvelope, rule: PolicyPermission) -> bool:
    if rule.tool != "*" and rule.tool != envelope.tool_name:
        return False
    if not _matches_operation(envelope.operation, rule.operations):
        return False
    if rule.resource_scope and not _matches_scope(envelope.resource, rule.resource_scope):
        return False
    return True


class DeterministicPolicyEvaluator:
    """Evaluates ActionEnvelopes against one or more PolicyDocuments."""

    def __init__(
        self,
        policies: list[PolicyDocument] | PolicyDocument,
        *,
        known_tools: set[str] | None = None,
    ) -> None:
        if isinstance(policies, PolicyDocument):
            self._policies = [policies]
        else:
            self._policies = list(policies)
        self._known_tools = set(known_tools) if known_tools is not None else None

    def evaluate(self, envelope: ActionEnvelope) -> PolicyEvaluationResult:
        """Deterministically evaluate an ActionEnvelope and return a PolicyEvaluationResult."""
        # 1. Identity check (defense in depth)
        if not envelope.principal_id.strip() or not envelope.agent_id.strip():
            return PolicyEvaluationResult(
                decision=EnforcementDecisionType.DENY,
                policy_id="system:identity_guard",
                reason="Missing principal_id or agent_id",
                matched_rule="missing_identity",
            )

        # 2. Unknown tool rejection
        if self._known_tools is not None and envelope.tool_name not in self._known_tools:
            return PolicyEvaluationResult(
                decision=EnforcementDecisionType.DENY,
                policy_id="system:tool_guard",
                reason=f"Unknown tool '{envelope.tool_name}' rejected by fail-closed default",
                matched_rule="unknown_tool",
            )

        # 3. Path traversal rejection if resource is provided
        if envelope.resource is not None and _normalize_resource(envelope.resource) is None:
            return PolicyEvaluationResult(
                decision=EnforcementDecisionType.DENY,
                policy_id="system:resource_guard",
                reason=f"Unsafe or invalid resource path '{envelope.resource}' rejected",
                matched_rule="unsafe_resource",
            )

        # 4. Find policies matching the principal role
        matching_policies = [
            p
            for p in self._policies
            if p.principal.role in ("*", envelope.principal_role)
        ]
        if not matching_policies:
            return PolicyEvaluationResult(
                decision=EnforcementDecisionType.DENY,
                policy_id="system:role_guard",
                reason=f"No policy found for principal role '{envelope.principal_role}'",
                matched_rule="unmatched_role",
            )

        # Evaluate across matching policies with strict precedence:
        # DENY > REQUIRE_APPROVAL > CONSTRAIN > ALLOW
        for policy in matching_policies:
            for rule in policy.restrictions:
                if rule.effect == EnforcementDecisionType.DENY and _restriction_matches(envelope, rule):
                    return PolicyEvaluationResult(
                        decision=EnforcementDecisionType.DENY,
                        policy_id=policy.policy_id,
                        reason=rule.reason or f"Explicitly denied by restriction on '{rule.tool}'",
                        matched_rule=f"restriction:deny:{rule.tool}",
                    )

        for policy in matching_policies:
            for rule in policy.restrictions:
                if (
                    rule.effect == EnforcementDecisionType.REQUIRE_APPROVAL
                    and _restriction_matches(envelope, rule)
                ):
                    return PolicyEvaluationResult(
                        decision=EnforcementDecisionType.REQUIRE_APPROVAL,
                        policy_id=policy.policy_id,
                        reason=rule.reason
                        or f"Human approval required for '{envelope.tool_name}'",
                        matched_rule=f"restriction:require_approval:{rule.tool}",
                        constraints=rule.constraints,
                    )

        for policy in matching_policies:
            for rule in policy.restrictions:
                if rule.effect == EnforcementDecisionType.CONSTRAIN and _restriction_matches(
                    envelope, rule
                ):
                    return PolicyEvaluationResult(
                        decision=EnforcementDecisionType.CONSTRAIN,
                        policy_id=policy.policy_id,
                        reason=rule.reason or f"Action constrained on '{rule.tool}'",
                        matched_rule=f"restriction:constrain:{rule.tool}",
                        constraints=rule.constraints,
                    )

        for policy in matching_policies:
            for perm in policy.permissions:
                if _permission_matches(envelope, perm):
                    if perm.constraints is not None:
                        return PolicyEvaluationResult(
                            decision=EnforcementDecisionType.CONSTRAIN,
                            policy_id=policy.policy_id,
                            reason=f"Permitted with constraints on '{perm.tool}'",
                            matched_rule=f"permission:constrain:{perm.tool}",
                            constraints=perm.constraints,
                        )
                    return PolicyEvaluationResult(
                        decision=EnforcementDecisionType.ALLOW,
                        policy_id=policy.policy_id,
                        reason=f"Permitted by policy '{policy.policy_id}' on '{perm.tool}'",
                        matched_rule=f"permission:allow:{perm.tool}",
                    )

        # 5. Default deny
        return PolicyEvaluationResult(
            decision=matching_policies[0].defaults.unmatched_action,
            policy_id=matching_policies[0].policy_id,
            reason=(
                f"No matching permission for tool='{envelope.tool_name}', "
                f"operation='{envelope.operation.value}', resource='{envelope.resource}'"
            ),
            matched_rule="default_deny",
        )
