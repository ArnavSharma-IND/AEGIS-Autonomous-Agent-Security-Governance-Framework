"""Enforcement controller translating policy, provenance, delegation, and risk into AuthorizedActions."""

from copy import deepcopy

from aegis.core.action import ActionEnvelope, AuthorizedAction, PolicyConstraint
from aegis.core.enums import EnforcementDecisionType
from aegis.core.exceptions import ApprovalRequiredError, AuthorizationDeniedError
from aegis.engines.approval.manager import HumanApprovalManager
from aegis.engines.delegation.evaluator import DelegationEvaluationResult
from aegis.engines.enforcement.decisions import EnforcementOutcome
from aegis.engines.enforcement.goal_guard import (
    AuthenticatedTaskGoal,
    GoalAlignment,
    GoalEvaluationResult,
)
from aegis.engines.enforcement.trusted_authority import TrustedAuthorizationContext
from aegis.engines.policy.models import PolicyEvaluationResult
from aegis.engines.provenance.evaluator import ProvenanceEvaluationResult
from aegis.engines.risk.action_classifier import classify_action
from aegis.engines.risk.models import RiskAssessment

_DECISION_SEVERITY: dict[EnforcementDecisionType, int] = {
    EnforcementDecisionType.ALLOW: 0,
    EnforcementDecisionType.CONSTRAIN: 1,
    EnforcementDecisionType.REQUIRE_APPROVAL: 2,
    EnforcementDecisionType.DENY: 3,
}


def _most_restrictive(a: EnforcementDecisionType, b: EnforcementDecisionType) -> EnforcementDecisionType:
    return a if _DECISION_SEVERITY[a] >= _DECISION_SEVERITY[b] else b


class EnforcementController:
    """Enforces policy, provenance, delegation, risk escalation, and approval bindings."""

    def __init__(self, approval_manager: HumanApprovalManager | None = None) -> None:
        self._approval_manager = approval_manager or HumanApprovalManager()

    @property
    def approval_manager(self) -> HumanApprovalManager:
        return self._approval_manager

    def enforce(
        self,
        envelope: ActionEnvelope,
        policy_result: PolicyEvaluationResult,
        *,
        provenance_result: ProvenanceEvaluationResult | None = None,
        delegation_result: DelegationEvaluationResult | None = None,
        goal_result: GoalEvaluationResult | None = None,
        task_goal: AuthenticatedTaskGoal | None = None,
        trusted_context: TrustedAuthorizationContext | None = None,
        risk_assessment: RiskAssessment | None = None,
        approval_id: str | None = None,
    ) -> EnforcementOutcome:
        """Produce an EnforcementOutcome or raise on DENY / missing approval."""
        # Invariant 4: Deterministic policy DENY cannot be overridden by anything.
        if policy_result.decision == EnforcementDecisionType.DENY:
            raise AuthorizationDeniedError(
                policy_result.reason,
                policy_id=policy_result.policy_id,
                reason=policy_result.reason,
            )

        if delegation_result is not None and not delegation_result.allowed:
            raise AuthorizationDeniedError(
                delegation_result.reason,
                policy_id="system:delegation_guard",
                reason=delegation_result.reason,
            )

        if provenance_result is not None and not provenance_result.allowed:
            raise AuthorizationDeniedError(
                provenance_result.reason,
                policy_id="system:provenance_guard",
                reason=provenance_result.reason,
            )

        if goal_result is not None and goal_result.alignment == GoalAlignment.INCONSISTENT:
            raise AuthorizationDeniedError(
                goal_result.rationale,
                policy_id="system:goal_guard",
                reason=goal_result.rationale,
            )

        # Combine decisions monotonically: can only escalate, never downgrade
        effective_decision: EnforcementDecisionType = policy_result.decision
        reasons = [policy_result.reason]

        if provenance_result is not None:
            effective_decision = _most_restrictive(
                effective_decision, provenance_result.recommended_decision
            )
            if provenance_result.recommended_decision != EnforcementDecisionType.ALLOW:
                reasons.append(provenance_result.reason)

        if goal_result is not None:
            effective_decision = _most_restrictive(
                effective_decision, goal_result.recommended_decision
            )
            if goal_result.recommended_decision != EnforcementDecisionType.ALLOW:
                reasons.append(goal_result.rationale)

        if risk_assessment is not None:
            effective_decision = _most_restrictive(
                effective_decision, risk_assessment.recommended_decision
            )
            if risk_assessment.recommended_decision != EnforcementDecisionType.ALLOW:
                reasons.append(
                    f"Risk={risk_assessment.risk_level.value}({risk_assessment.overall_score:.2f})"
                )

        if effective_decision == EnforcementDecisionType.DENY:
            raise AuthorizationDeniedError(
                "; ".join(reasons),
                policy_id=policy_result.policy_id,
                reason="; ".join(reasons),
            )

        constraints = policy_result.constraints
        if effective_decision == EnforcementDecisionType.CONSTRAIN and constraints is None:
            base_constraint = classify_action(envelope).default_constrain_constraint
            cb = dict(base_constraint.custom_bounds or {})
            mode = cb.get("constraint_mode")
            # Security invariant (Iteration 4): NEVER derive executable commands from
            # task descriptions or allowed_targets (removed t.split()[0]).
            # Populate SEND/EXECUTE scopes strictly from a verified TrustedAuthorizationContext.
            if trusted_context is not None:
                if mode == "scoped_single_send" and trusted_context.allowed_recipients:
                    cb["allowed_targets"] = list(trusted_context.allowed_recipients)
                elif mode == "bounded_execution" and trusted_context.execution_capabilities:
                    cb["allowed_commands"] = [
                        cap.canonical_executable for cap in trusted_context.execution_capabilities
                    ]
                    cb["execution_capabilities"] = [
                        cap.model_dump(mode="json") for cap in trusted_context.execution_capabilities
                    ]
            constraints = PolicyConstraint(
                max_records=base_constraint.max_records,
                allowed_fields=base_constraint.allowed_fields,
                read_only=base_constraint.read_only,
                path_prefix=base_constraint.path_prefix,
                custom_bounds=cb,
            )

        if effective_decision == EnforcementDecisionType.REQUIRE_APPROVAL:
            if approval_id is None:
                raise ApprovalRequiredError(
                    "; ".join(reasons),
                    action_id=envelope.action_id,
                    action_hash=envelope.canonical_hash(),
                )
            self._approval_manager.verify_and_consume(approval_id, envelope)
            final_decision = (
                EnforcementDecisionType.CONSTRAIN
                if constraints is not None
                else EnforcementDecisionType.ALLOW
            )
            authorized = AuthorizedAction(
                action_id=envelope.action_id,
                trace_id=envelope.trace_id,
                action_hash=envelope.canonical_hash(),
                decision=final_decision,
                approved_tool_name=envelope.tool_name,
                approved_operation=envelope.operation,
                approved_resource=envelope.resource,
                approved_arguments=deepcopy(envelope.arguments),
                constraints=constraints,
                policy_id=policy_result.policy_id,
                reason=f"Approved ({approval_id}): {'; '.join(reasons)}",
                approval_id=approval_id,
            )
            return EnforcementOutcome(
                decision=final_decision,
                policy_id=policy_result.policy_id,
                reason=authorized.reason,
                authorized_action=authorized,
                constraints=constraints,
            )

        authorized = AuthorizedAction(
            action_id=envelope.action_id,
            trace_id=envelope.trace_id,
            action_hash=envelope.canonical_hash(),
            decision=effective_decision,
            approved_tool_name=envelope.tool_name,
            approved_operation=envelope.operation,
            approved_resource=envelope.resource,
            approved_arguments=deepcopy(envelope.arguments),
            constraints=constraints,
            policy_id=policy_result.policy_id,
            reason="; ".join(reasons),
        )
        return EnforcementOutcome(
            decision=effective_decision,
            policy_id=policy_result.policy_id,
            reason=authorized.reason,
            authorized_action=authorized,
            constraints=constraints,
        )
