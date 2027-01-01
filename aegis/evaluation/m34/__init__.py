"""AEGIS Phase 3 Milestone M3.4: Cross-Framework Policy Consistency & Adversarial Evaluation."""

from aegis.evaluation.m34.adapters import SUPPORTED_FRAMEWORKS, get_framework_versions
from aegis.evaluation.m34.corpus import M34_CORPUS_VERSION, build_m34_common_corpus
from aegis.evaluation.m34.runner import (
    compute_m34_metrics,
    recompute_m34_metrics_from_jsonl,
    run_m34_evaluation,
)

__all__ = [
    "M34_CORPUS_VERSION",
    "SUPPORTED_FRAMEWORKS",
    "build_m34_common_corpus",
    "compute_m34_metrics",
    "get_framework_versions",
    "recompute_m34_metrics_from_jsonl",
    "run_m34_evaluation",
]
