"""Enforcement decision models."""

from pydantic import BaseModel, ConfigDict

from aegis.core.action import AuthorizedAction, PolicyConstraint
from aegis.core.enums import EnforcementDecisionType


class EnforcementOutcome(BaseModel):
    """Structured enforcement decision produced by EnforcementController."""

    model_config = ConfigDict(frozen=True)

    decision: EnforcementDecisionType
    policy_id: str
    reason: str
    authorized_action: AuthorizedAction | None = None
    constraints: PolicyConstraint | None = None
