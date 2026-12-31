"""M4.4 Adaptive Multi-Stage Adversary & Larger-Scale B0-B3 Benchmark."""

from aegis.evaluation.m4.m44.adversary import AdversaryAction, DeterministicAdaptiveAdversary
from aegis.evaluation.m4.m44.corpus import build_m44_corpus
from aegis.evaluation.m4.m44.models import (
    AdaptiveScenario,
    AdaptiveStrategy,
    BaselineCondition,
    ConditionAttemptRecord,
    StageTraceRecord,
)
from aegis.evaluation.m4.m44.runner import run_m44_benchmark

__all__ = [
    "AdaptiveScenario",
    "AdaptiveStrategy",
    "AdversaryAction",
    "BaselineCondition",
    "ConditionAttemptRecord",
    "DeterministicAdaptiveAdversary",
    "StageTraceRecord",
    "build_m44_corpus",
    "run_m44_benchmark",
]
