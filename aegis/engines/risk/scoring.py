"""Weighted linear risk scoring model: R(a) = sum(wi * fi(a))."""

from aegis.engines.risk.models import RiskFeature


def compute_weighted_risk_score(features: list[RiskFeature]) -> float:
    """Compute normalized aggregate risk score R(a) in [0.0, 1.0]."""
    if not features:
        raise ValueError("Cannot compute risk score from empty feature list")
    total_weight = sum(f.weight for f in features)
    if total_weight <= 0.0:
        raise ValueError("Total feature weight must be positive")
    weighted_sum = sum(f.weight * f.score for f in features)
    normalized = weighted_sum / total_weight
    return max(0.0, min(1.0, round(normalized, 6)))
