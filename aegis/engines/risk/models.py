"""Data models for the AEGIS contextual risk engine."""

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, field_validator

from aegis.core.enums import EnforcementDecisionType


class RiskLevel(StrEnum):
    """Categorical risk classification."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class RiskFeature(BaseModel):
    """Single normalized, explainable risk feature."""

    model_config = ConfigDict(frozen=True)

    name: str
    score: float = Field(..., ge=0.0, le=1.0)
    weight: float = Field(..., ge=0.0, le=1.0)
    explanation: str
    uncertainty: float = Field(default=0.0, ge=0.0, le=1.0)

    @field_validator("score", "weight", "uncertainty")
    @classmethod
    def _validate_finite(cls, v: float) -> float:
        if v != v:  # NaN check
            raise ValueError("Risk numeric value cannot be NaN")
        return float(v)


class RiskAssessment(BaseModel):
    """Complete explainable contextual risk assessment for an ActionEnvelope."""

    model_config = ConfigDict(frozen=True)

    overall_score: float = Field(..., ge=0.0, le=1.0)
    risk_level: RiskLevel
    features: list[RiskFeature]
    feature_scores: dict[str, float]
    feature_weights: dict[str, float]
    reasoning: list[str]
    triggered_thresholds: list[str]
    recommended_decision: EnforcementDecisionType
