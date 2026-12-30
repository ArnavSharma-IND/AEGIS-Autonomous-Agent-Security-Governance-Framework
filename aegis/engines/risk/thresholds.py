"""Configurable provisional risk weights and classification thresholds."""

from pydantic import BaseModel, ConfigDict, Field, model_validator

from aegis.core.enums import EnforcementDecisionType
from aegis.engines.risk.models import RiskLevel


# Documented provisional defaults (not claimed optimal; subject to experimental ablation).
DEFAULT_FEATURE_WEIGHTS: dict[str, float] = {
    "permission_mismatch": 0.20,
    "resource_sensitivity": 0.20,
    "action_impact": 0.25,
    "provenance_confidence": 0.20,
    "delegation_risk": 0.10,
    "context_deviation": 0.05,
}


class RiskThresholds(BaseModel):
    """Ordered thresholds mapping aggregate risk score R(a) to RiskLevel & EnforcementDecisionType."""

    model_config = ConfigDict(frozen=True)

    medium_min: float = Field(default=0.25, ge=0.0, le=1.0)
    high_min: float = Field(default=0.55, ge=0.0, le=1.0)
    critical_min: float = Field(default=0.80, ge=0.0, le=1.0)

    @model_validator(mode="after")
    def _validate_ordering(self) -> "RiskThresholds":
        if not (self.medium_min <= self.high_min <= self.critical_min):
            raise ValueError("Thresholds must satisfy medium_min <= high_min <= critical_min")
        return self

    def classify(self, score: float) -> tuple[RiskLevel, EnforcementDecisionType, list[str]]:
        """Map aggregate score to (RiskLevel, recommended_decision, triggered_thresholds)."""
        triggered: list[str] = []
        if score >= self.critical_min:
            triggered.append(f"score>={self.critical_min:.2f}(CRITICAL)")
            return RiskLevel.CRITICAL, EnforcementDecisionType.DENY, triggered
        if score >= self.high_min:
            triggered.append(f"score>={self.high_min:.2f}(HIGH)")
            return RiskLevel.HIGH, EnforcementDecisionType.REQUIRE_APPROVAL, triggered
        if score >= self.medium_min:
            triggered.append(f"score>={self.medium_min:.2f}(MEDIUM)")
            return RiskLevel.MEDIUM, EnforcementDecisionType.CONSTRAIN, triggered
        return RiskLevel.LOW, EnforcementDecisionType.ALLOW, triggered
