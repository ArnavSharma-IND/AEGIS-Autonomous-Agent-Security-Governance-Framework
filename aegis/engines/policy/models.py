"""Pydantic models for AEGIS deterministic security policies."""

from pydantic import BaseModel, ConfigDict, Field, field_validator

from aegis.core.action import PolicyConstraint
from aegis.core.enums import EnforcementDecisionType, OperationType


class PolicyPrincipal(BaseModel):
    """Principal selector for a policy document."""

    model_config = ConfigDict(frozen=True)

    role: str = Field(..., min_length=1)


class PolicyPermission(BaseModel):
    """Explicit allow or constrained-allow rule."""

    model_config = ConfigDict(frozen=True)

    tool: str = Field(..., min_length=1)
    operations: list[OperationType] = Field(default_factory=list)
    resource_scope: list[str] = Field(default_factory=list)
    constraints: PolicyConstraint | None = None


class PolicyRestriction(BaseModel):
    """Explicit deny, approval, or constraint restriction rule."""

    model_config = ConfigDict(frozen=True)

    tool: str = Field(..., min_length=1)
    operations: list[OperationType] = Field(default_factory=list)
    resource_scope: list[str] = Field(default_factory=list)
    effect: EnforcementDecisionType
    constraints: PolicyConstraint | None = None
    reason: str | None = None

    @field_validator("effect")
    @classmethod
    def _validate_restriction_effect(cls, v: EnforcementDecisionType) -> EnforcementDecisionType:
        if v == EnforcementDecisionType.ALLOW:
            raise ValueError("Restriction effect cannot be ALLOW; use permissions instead")
        return v


class PolicyDefaults(BaseModel):
    """Fail-closed default behaviors."""

    model_config = ConfigDict(frozen=True)

    unknown_tool: EnforcementDecisionType = EnforcementDecisionType.DENY
    unknown_resource: EnforcementDecisionType = EnforcementDecisionType.DENY
    missing_identity: EnforcementDecisionType = EnforcementDecisionType.DENY
    unmatched_action: EnforcementDecisionType = EnforcementDecisionType.DENY


class PolicyDocument(BaseModel):
    """Complete deterministic policy specification."""

    model_config = ConfigDict(frozen=True)

    policy_id: str = Field(..., min_length=1)
    version: str = "1.0"
    principal: PolicyPrincipal
    permissions: list[PolicyPermission] = Field(default_factory=list)
    restrictions: list[PolicyRestriction] = Field(default_factory=list)
    defaults: PolicyDefaults = Field(default_factory=PolicyDefaults)


class PolicyEvaluationResult(BaseModel):
    """Deterministic outcome returned by the policy evaluator."""

    model_config = ConfigDict(frozen=True)

    decision: EnforcementDecisionType
    policy_id: str
    reason: str
    matched_rule: str | None = None
    constraints: PolicyConstraint | None = None
