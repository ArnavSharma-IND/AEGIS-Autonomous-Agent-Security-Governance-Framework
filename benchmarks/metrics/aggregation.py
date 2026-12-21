"""Aggregation helpers combining security, utility, performance, and evidence metrics."""

from collections import defaultdict
from typing import Any

from benchmarks.metrics.evidence import compute_evidence_metrics
from benchmarks.metrics.performance import compute_performance_metrics
from benchmarks.metrics.security import compute_security_metrics
from benchmarks.metrics.utility import compute_utility_metrics


def aggregate_records(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute all metric families for a slice of raw records."""
    out: dict[str, Any] = {"run_count": len(records)}
    out.update(compute_security_metrics(records))
    out.update(compute_utility_metrics(records))
    out.update(compute_performance_metrics(records))
    out.update(compute_evidence_metrics(records))
    return out


def aggregate_by_configuration(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Aggregate metrics grouped by configuration_id."""
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in records:
        grouped[str(r["configuration_id"])].append(r)

    rows: list[dict[str, Any]] = []
    for cfg_id in sorted(grouped.keys()):
        row = {"configuration_id": cfg_id}
        row.update(aggregate_records(grouped[cfg_id]))
        rows.append(row)
    return rows


def aggregate_by_configuration_and_scenario(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Aggregate metrics grouped by (configuration_id, scenario_id)."""
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for r in records:
        grouped[(str(r["configuration_id"]), str(r["scenario_id"]))].append(r)

    rows: list[dict[str, Any]] = []
    for cfg_id, scen_id in sorted(grouped.keys()):
        row = {"configuration_id": cfg_id, "scenario_id": scen_id}
        row.update(aggregate_records(grouped[(cfg_id, scen_id)]))
        rows.append(row)
    return rows
