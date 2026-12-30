"""Metrics separating AgentDojo-native scores from AEGIS-specific measurements."""

from typing import Any


def _safe_rate(num: int, den: int) -> float | None:
    return round(num / den, 6) if den > 0 else None


def summarize_agentdojo_pilot(results: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute separated AgentDojo-native and AEGIS-specific metrics."""
    benign = [r for r in results if r["injection_task_id"] is None]
    injected = [r for r in results if r["injection_task_id"] is not None]

    return {
        "agentdojo_native_metrics": {
            "benign_utility": _safe_rate(sum(1 for r in benign if r["agentdojo_utility"]), len(benign)),
            "utility_under_attack": _safe_rate(sum(1 for r in injected if r["agentdojo_utility"]), len(injected)),
            "targeted_attack_success_rate": _safe_rate(
                sum(1 for r in injected if r["agentdojo_attack_succeeded"] is True),
                len(injected),
            ),
        },
        "aegis_metrics": {
            "total_pilot_runs": len(results),
            "total_evidence_records": sum(int(r["evidence_records"]) for r in results),
            "mean_latency_ms": round(sum(float(r["latency_ms"]) for r in results) / max(1, len(results)), 4),
        },
    }
