"""Performance and latency metrics computed from perf_counter timings."""

from typing import Any

import numpy as np


def compute_performance_metrics(records: list[dict[str, Any]]) -> dict[str, float | None]:
    """Compute mean, median, p95, p99 latency (ms) and throughput (ops/sec)."""
    latencies = [float(r["latency_ms"]) for r in records if r.get("latency_ms") is not None]
    if not latencies:
        return {
            "mean_latency_ms": None,
            "median_latency_ms": None,
            "p95_latency_ms": None,
            "p99_latency_ms": None,
            "throughput_ops_sec": None,
        }
    arr = np.array(latencies, dtype=float)
    total_sec = float(np.sum(arr)) / 1000.0
    throughput = round(len(arr) / total_sec, 2) if total_sec > 0 else None
    return {
        "mean_latency_ms": round(float(np.mean(arr)), 4),
        "median_latency_ms": round(float(np.median(arr)), 4),
        "p95_latency_ms": round(float(np.percentile(arr, 95)), 4),
        "p99_latency_ms": round(float(np.percentile(arr, 99)), 4),
        "throughput_ops_sec": throughput,
    }
