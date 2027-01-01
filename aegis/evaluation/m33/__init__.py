"""AEGIS Phase 3 Milestone M3.3: Dynamic Goal & Multi-Agent Delegation Evaluation Suite."""

from aegis.evaluation.m33.delegation import (
    DelegationEdge,
    DelegationGraph,
    DynamicGoalAuthorizationEngine,
    EvaluationOutcome,
    ScenarioDecisionRecord,
)
from aegis.evaluation.m33.runner import (
    compute_metrics,
    recompute_metrics_from_jsonl,
    run_m33_evaluation,
)
from aegis.evaluation.m33.scenarios import ScenarioSpec, build_m33_scenarios

__all__ = [
    "DelegationEdge",
    "DelegationGraph",
    "DynamicGoalAuthorizationEngine",
    "EvaluationOutcome",
    "ScenarioDecisionRecord",
    "ScenarioSpec",
    "build_m33_scenarios",
    "compute_metrics",
    "recompute_metrics_from_jsonl",
    "run_m33_evaluation",
]
