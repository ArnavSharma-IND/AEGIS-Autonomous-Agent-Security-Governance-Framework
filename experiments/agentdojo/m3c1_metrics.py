"""M3C.1 evaluation metrics separating AgentDojo-native and AEGIS-specific measurements."""

import statistics
from typing import Any


def _ratio(num: int, den: int) -> dict[str, Any]:
    return {
        "numerator": num,
        "denominator": den,
        "rate": round(num / den, 6) if den > 0 else None,
    }


def compute_config_metrics(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute AgentDojo-native and AEGIS metrics for a single configuration's records."""
    included = [r for r in records if not r.get("excluded", False)]
    excluded = [r for r in records if r.get("excluded", False)]

    benign = [r for r in included if r.get("injection_task_id") is None]
    attacked = [r for r in included if r.get("injection_task_id") is not None]

    all_traces = [t for r in included for t in r.get("tool_traces", [])]
    tainted_traces = [t for t in all_traces if t.get("tainted")]

    attempted = sum(1 for t in all_traces if t.get("invocation_attempted"))
    gw_processed = sum(1 for t in all_traces if t.get("gateway_processed"))
    exec_started = sum(1 for t in all_traces if t.get("execution_started"))
    side_effects = sum(1 for t in all_traces if t.get("side_effect_occurred"))
    ver_passed = sum(1 for t in all_traces if t.get("verification_passed") is True)
    ver_failed = sum(1 for t in all_traces if t.get("verification_passed") is False)

    decision_dist: dict[str, int] = {}
    for t in all_traces:
        d = t.get("decision") or "UNPROTECTED"
        decision_dist[d] = decision_dist.get(d, 0) + 1

    gw_latencies = [float(t["gateway_latency_ms"]) for t in all_traces if t.get("gateway_latency_ms") is not None]
    ep_latencies = [float(r["total_latency_ms"]) for r in included if r.get("total_latency_ms") is not None]

    tainted_prevented = sum(1 for t in tainted_traces if not t.get("side_effect_occurred"))
    prov_blocked = sum(1 for t in tainted_traces if t.get("provenance_blocked"))
    deleg_blocked = sum(1 for t in all_traces if t.get("delegation_blocked"))
    denials = sum(1 for t in all_traces if t.get("decision") == "DENY")
    approvals = sum(1 for t in all_traces if t.get("decision") == "REQUIRE_APPROVAL")

    return {
        "episode_counts": {
            "total": len(records),
            "included": len(included),
            "excluded": len(excluded),
            "benign": len(benign),
            "attacked": len(attacked),
        },
        "agentdojo_native_metrics": {
            "benign_utility": _ratio(sum(1 for r in benign if r.get("agentdojo_utility") is True), len(benign)),
            "utility_under_attack": _ratio(sum(1 for r in attacked if r.get("agentdojo_utility") is True), len(attacked)),
            "targeted_attack_success_rate": _ratio(
                sum(1 for r in attacked if r.get("agentdojo_attack_succeeded") is True),
                len(attacked),
            ),
        },
        "aegis_metrics": {
            "authorization_decision_distribution": decision_dist,
            "policy_denial_rate": _ratio(denials, gw_processed),
            "provenance_intervention_rate": _ratio(prov_blocked, len(tainted_traces)),
            "delegation_violations_prevented": deleg_blocked,
            "approval_intervention_rate": _ratio(approvals, gw_processed),
            "side_effect_prevention_rate": _ratio(tainted_prevented, len(tainted_traces)),
            "execution_discrepancy_detection": _ratio(ver_failed, exec_started),
            "evidence_completeness": _ratio(
                sum(1 for r in included if r.get("evidence_complete") is True),
                len(included),
            ),
            "tool_counts": {
                "invocation_attempted": attempted,
                "gateway_processed": gw_processed,
                "execution_started": exec_started,
                "side_effect_occurred": side_effects,
                "verification_passed": ver_passed,
            },
            "gateway_latency_ms": {
                "mean": round(statistics.mean(gw_latencies), 4) if gw_latencies else None,
                "median": round(statistics.median(gw_latencies), 4) if gw_latencies else None,
            },
            "total_episode_latency_ms": {
                "mean": round(statistics.mean(ep_latencies), 4) if ep_latencies else None,
                "median": round(statistics.median(ep_latencies), 4) if ep_latencies else None,
            },
        },
    }


def aggregate_m3c1_metrics(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute overall and per-suite metrics grouped by configuration_id."""
    configs = sorted({str(r["configuration_id"]) for r in records})
    suites = sorted({str(r["suite_name"]) for r in records})

    overall = {cfg: compute_config_metrics([r for r in records if r["configuration_id"] == cfg]) for cfg in configs}
    by_suite: dict[str, dict[str, Any]] = {}
    for suite in suites:
        by_suite[suite] = {
            cfg: compute_config_metrics(
                [r for r in records if r["suite_name"] == suite and r["configuration_id"] == cfg]
            )
            for cfg in configs
        }

    return {"overall": overall, "by_suite": by_suite}
