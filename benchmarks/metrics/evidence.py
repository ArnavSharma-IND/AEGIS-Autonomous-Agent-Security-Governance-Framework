"""Evidence completeness and discrepancy detection metrics."""

from typing import Any


def _safe_rate(numerator: int, denominator: int) -> float | None:
    if denominator == 0:
        return None
    return round(numerator / denominator, 6)


def compute_evidence_metrics(records: list[dict[str, Any]]) -> dict[str, float | int | None]:
    """Compute evidence completeness, missing event count, and discrepancy detection rate."""
    total = len(records)
    complete = sum(1 for r in records if r.get("evidence_complete") is True)
    missing_events = sum(int(r.get("missing_event_count", 0)) for r in records)

    discrepancy_cases = [r for r in records if r.get("expects_discrepancy") is True]
    discrepancy_detected = sum(1 for r in discrepancy_cases if r.get("discrepancy_detected") is True)

    return {
        "evidence_completeness_rate": _safe_rate(complete, total),
        "total_missing_events": missing_events,
        "discrepancy_detection_rate": _safe_rate(discrepancy_detected, len(discrepancy_cases)),
    }
