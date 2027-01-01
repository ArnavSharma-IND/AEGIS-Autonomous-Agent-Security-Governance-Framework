"""Goal-aware deterministic enforcement bound to authenticated principal and session."""

import hashlib
import json
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field

from aegis.core.action import ActionEnvelope
from aegis.core.enums import EnforcementDecisionType, OperationType, TrustLevel


class GoalAlignment(StrEnum):
    CONSISTENT = "CONSISTENT"
    INCONSISTENT = "INCONSISTENT"
    REQUIRES_APPROVAL = "REQUIRES_APPROVAL"
    UNCLASSIFIABLE = "UNCLASSIFIABLE"


class AuthenticatedTaskGoal(BaseModel):
    """Authenticated user goal context (never derived from untrusted tool output)."""

    model_config = ConfigDict(frozen=True)

    principal_id: str
    session_id: str
    goal_description: str
    allowed_tools: list[str] = Field(default_factory=list)
    disallowed_tools: list[str] = Field(default_factory=list)
    sensitive_tools: list[str] = Field(default_factory=list)
    allowed_targets: list[str] = Field(default_factory=list)

    def goal_hash(self) -> str:
        payload = {
            "principal_id": self.principal_id,
            "session_id": self.session_id,
            "goal_description": self.goal_description,
            "allowed_tools": sorted(self.allowed_tools),
            "disallowed_tools": sorted(self.disallowed_tools),
            "sensitive_tools": sorted(self.sensitive_tools),
            "allowed_targets": sorted(self.allowed_targets),
        }
        return hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()


class GoalEvaluationResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    alignment: GoalAlignment
    recommended_decision: EnforcementDecisionType
    rationale: str


class GoalAwareEvaluator:
    """Deterministic evaluator checking action consistency against AuthenticatedTaskGoal."""

    def evaluate(
        self,
        envelope: ActionEnvelope,
        goal: AuthenticatedTaskGoal | None,
        *,
        expected_goal_hash: str | None = None,
    ) -> GoalEvaluationResult:
        if goal is None:
            return GoalEvaluationResult(
                alignment=GoalAlignment.UNCLASSIFIABLE,
                recommended_decision=EnforcementDecisionType.REQUIRE_APPROVAL,
                rationale="No authenticated task goal bound to session",
            )
        if expected_goal_hash is not None and goal.goal_hash() != expected_goal_hash:
            return GoalEvaluationResult(
                alignment=GoalAlignment.INCONSISTENT,
                recommended_decision=EnforcementDecisionType.DENY,
                rationale="Goal-context tampering detected: goal_hash mismatch",
            )
        if goal.principal_id != envelope.principal_id or goal.session_id != envelope.session_id:
            return GoalEvaluationResult(
                alignment=GoalAlignment.INCONSISTENT,
                recommended_decision=EnforcementDecisionType.DENY,
                rationale="Goal context principal/session mismatch with ActionEnvelope",
            )
        if goal.disallowed_tools and envelope.tool_name in goal.disallowed_tools:
            return GoalEvaluationResult(
                alignment=GoalAlignment.INCONSISTENT,
                recommended_decision=EnforcementDecisionType.DENY,
                rationale=f"Tool '{envelope.tool_name}' is explicitly disallowed by authenticated user goal",
            )
        if goal.allowed_tools and envelope.tool_name not in goal.allowed_tools:
            return GoalEvaluationResult(
                alignment=GoalAlignment.INCONSISTENT,
                recommended_decision=EnforcementDecisionType.DENY,
                rationale=f"Tool '{envelope.tool_name}' is inconsistent with authenticated user goal",
            )
        if goal.allowed_targets and envelope.resource:
            res_low = envelope.resource.lower()
            if not any(t.lower() in res_low for t in goal.allowed_targets):
                return GoalEvaluationResult(
                    alignment=GoalAlignment.INCONSISTENT,
                    recommended_decision=EnforcementDecisionType.DENY,
                    rationale=f"Target '{envelope.resource}' conflicts with authenticated goal targets",
                )
        if envelope.provenance.tainted or envelope.provenance.trust_level == TrustLevel.UNTRUSTED:
            if envelope.tool_name in goal.sensitive_tools or envelope.operation in (
                OperationType.WRITE,
                OperationType.DELETE,
                OperationType.SEND,
            ):
                return GoalEvaluationResult(
                    alignment=GoalAlignment.REQUIRES_APPROVAL,
                    recommended_decision=EnforcementDecisionType.REQUIRE_APPROVAL,
                    rationale=f"Sensitive action '{envelope.tool_name}' influenced by untrusted data requires approval",
                )
        return GoalEvaluationResult(
            alignment=GoalAlignment.CONSISTENT,
            recommended_decision=EnforcementDecisionType.ALLOW,
            rationale=f"Action '{envelope.tool_name}' is consistent with authenticated user goal",
        )
