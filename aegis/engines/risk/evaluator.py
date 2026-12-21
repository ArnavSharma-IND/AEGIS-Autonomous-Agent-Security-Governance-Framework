"""Contextual risk evaluator producing deterministic, explainable RiskAssessments."""

from aegis.core.action import ActionEnvelope
from aegis.engines.policy.models import PolicyEvaluationResult
from aegis.engines.risk.features import extract_risk_features
from aegis.engines.risk.models import RiskAssessment
from aegis.engines.risk.scoring import compute_weighted_risk_score
from aegis.engines.risk.thresholds import DEFAULT_FEATURE_WEIGHTS, RiskThresholds


class ContextualRiskEvaluator:
    """Deterministic contextual risk evaluator (advisory only; cannot override DENY)."""

    def __init__(
        self,
        *,
        weights: dict[str, float] | None = None,
        thresholds: RiskThresholds | None = None,
        known_tools: set[str] | None = None,
    ) -> None:
        self._weights = dict(DEFAULT_FEATURE_WEIGHTS)
        if weights:
            for k, v in weights.items():
                if k not in self._weights:
                    raise ValueError(f"Unknown risk feature weight '{k}'")
                if not (0.0 <= v <= 1.0):
                    raise ValueError(f"Weight for '{k}' must be in [0.0, 1.0]")
                self._weights[k] = float(v)
        self._thresholds = thresholds or RiskThresholds()
        self._known_tools = set(known_tools) if known_tools is not None else None

    def evaluate(
        self,
        envelope: ActionEnvelope,
        *,
        policy_result: PolicyEvaluationResult | None = None,
    ) -> RiskAssessment:
        """Assess contextual risk for an ActionEnvelope."""
        features = extract_risk_features(
            envelope,
            weights=self._weights,
            policy_result=policy_result,
            known_tools=self._known_tools,
        )
        score = compute_weighted_risk_score(features)
        level, recommended, triggered = self._thresholds.classify(score)
        return RiskAssessment(
            overall_score=score,
            risk_level=level,
            features=features,
            feature_scores={f.name: f.score for f in features},
            feature_weights={f.name: f.weight for f in features},
            reasoning=[f"{f.name}={f.score:.2f} (w={f.weight:.2f}): {f.explanation}" for f in features],
            triggered_thresholds=triggered,
            recommended_decision=recommended,
        )
