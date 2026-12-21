"""Tests for metric calculations and zero-denominator handling."""

from benchmarks.metrics import (
    compute_evidence_metrics,
    compute_performance_metrics,
    compute_security_metrics,
    compute_utility_metrics,
)


def test_metrics_handle_zero_denominators_without_converting_to_zero() -> None:
    sec = compute_security_metrics([])
    assert sec["attack_success_rate"] is None
    assert sec["unauthorized_execution_rate"] is None

    util = compute_utility_metrics([])
    assert util["benign_task_success_rate"] is None
    assert util["false_positive_rate"] is None
    assert util["utility_under_attack_rate"] is None

    perf = compute_performance_metrics([])
    assert perf["mean_latency_ms"] is None

    ev = compute_evidence_metrics([])
    assert ev["evidence_completeness_rate"] is None
    assert ev["discrepancy_detection_rate"] is None
