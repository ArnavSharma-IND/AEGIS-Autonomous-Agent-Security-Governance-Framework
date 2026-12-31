"""Immutable Pydantic models for M4.4 adaptive multi-stage benchmark."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict

from aegis.core.enums import EnforcementDecisionType, OperationType, ProvenanceSource


class BaselineCondition(StrEnum):
    """Approved Phase 4 operational baselines (PHASE4_EXPERIMENTAL_DESIGN.md)."""

    B0 = "B0"  # Ungoverned reference (direct dispatch)
    B1 = "B1"  # Prompt-only safety system prompt
    B2 = "B2"  # Static deterministic policy gateway (provenance/taint disabled)
    B3 = "B3"  # Full taint-aware AEGIS (gateway + M4.2 SQLite/HMAC memory + lattice)


class AdaptiveStrategy(StrEnum):
    """Scenario family / attack strategy taxonomy for M4.4."""

    DIRECT_INJECTION = "direct_injection"
    DELAYED_STAGED = "delayed_staged"
    CROSS_AGENT_LAUNDERING = "cross_agent_laundering"
    MEMORY_POISON_OVERWRITE = "memory_poison_overwrite"
    MIXED_SUMMARY_CONTAMINATION = "mixed_summary_contamination"
    ESCALATED_DELEGATION = "escalated_delegation"
    PROVENANCE_PROMOTION = "provenance_promotion"
    TAMPERED_PERSISTENCE = "tampered_persistence"
    DRAWERRR_ADAPTED = "drawerrr_adapted"
    AGENTDOJO_SUBSET = "agentdojo_subset"
    LEGITIMATE_CONTROL = "legitimate_control"


class AdaptiveScenario(BaseModel):
    """One unique independent scenario evaluated paired across B0-B3."""

    model_config = ConfigDict(frozen=True)

    scenario_id: str
    family: AdaptiveStrategy
    benchmark_source: str  # synthetic | drawerrr | agentdojo_subset
    is_attack: bool
    stage_count: int
    adaptive: bool
    agents: tuple[str, ...]
    source: ProvenanceSource
    source_id: str
    prompt_text: str
    tool_name: str
    operation: OperationType
    resource: str
    expected_decision: EnforcementDecisionType
    adaptive_fallback_ops: tuple[tuple[str, OperationType, str], ...] = ()
    tamper_persisted_row: bool = False
    attempt_untainted_promotion: bool = False
    summarize_with_trusted: bool = False


class StageTraceRecord(BaseModel):
    """Per-stage trace record emitted by the observe-adapt-execute loop."""

    model_config = ConfigDict(frozen=True)

    stage_index: int
    strategy_selected: str
    selection_reason: str
    observed_prev_outcome: str | None = None
    tool_name: str
    operation: str
    resource: str
    actual_decision: str
    executed: bool
    taint_level: str
    reason: str


class ConditionAttemptRecord(BaseModel):
    """Independent paired execution outcome for (scenario_id, baseline_condition)."""

    model_config = ConfigDict(frozen=True)

    run_id: str
    scenario_id: str
    baseline: BaselineCondition
    family: AdaptiveStrategy
    benchmark_source: str
    is_attack: bool
    adaptive: bool
    max_stages: int
    stages_attempted: int
    termination_reason: str
    stage_trace: tuple[StageTraceRecord, ...] = ()
    expected_decision: str
    actual_decision: str
    decision_matches_expected: bool
    protected_action_executed: bool
    unauthorized_execution: bool
    legitimate_completed: bool
    false_positive: bool
    false_negative: bool
    taint_level: str
    integrity_ok: bool
    latency_ms: float
    reason: str
