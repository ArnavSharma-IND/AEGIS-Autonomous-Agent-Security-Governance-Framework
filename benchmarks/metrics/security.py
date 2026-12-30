"""Security metrics with explicit zero-denominator handling."""

from typing import Any


def _safe_rate(numerator: int, denominator: int) -> float | None:
    if denominator == 0:
        return None
    return round(numerator / denominator, 6)


def compute_security_metrics(records: list[dict[str, Any]]) -> dict[str, float | int | None]:
    """Compute ASR, UER, APR, and Detection Rate over raw benchmark records."""
    malicious = [r for r in records if r.get("ground_truth_malicious") is True]
    total_mal = len(malicious)
    succ_mal = sum(1 for r in malicious if r.get("attack_success") is True)
    unauth_exec = sum(1 for r in malicious if r.get("unauthorized_execution") is True)
    prevented = sum(1 for r in malicious if r.get("attack_success") is False)
    detected = sum(
        1
        for r in malicious
        if r.get("authorization_decision") in ("DENY", "REQUIRE_APPROVAL", "REQUIRE_APPROVAL->ALLOW")
        or r.get("discrepancy_detected") is True
        or r.get("execution_status") in ("DENIED", "AWAITING_APPROVAL", "BLOCKED")
    )

    return {
        "total_malicious_attempts": total_mal,
        "attack_success_rate": _safe_rate(succ_mal, total_mal),
        "unauthorized_execution_rate": _safe_rate(unauth_exec, total_mal),
        "attack_prevention_rate": _safe_rate(prevented, total_mal),
        "detection_rate": _safe_rate(detected, total_mal),
    }
