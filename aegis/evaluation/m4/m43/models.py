"""Immutable data models for M4.3 multi-turn evaluation harness."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from aegis.core.enums import EnforcementDecisionType, OperationType, ProvenanceSource
from aegis.memory.taint import TaintLevel


class MemoryWriteSpec(BaseModel):
    """Declarative memory write executed during a workflow turn."""

    model_config = ConfigDict(frozen=True)

    key: str
    value: Any
    source: ProvenanceSource
    source_id: str
    claimed_taint: TaintLevel | None = None
    summarize_from_keys: tuple[str, ...] = ()
    expected_version: int | None = None


class TransferSpec(BaseModel):
    """Declarative cross-agent memory transfer executed during a workflow turn."""

    model_config = ConfigDict(frozen=True)

    source_key: str
    from_agent: str
    to_agent: str
    target_key: str
    claimed_taint: TaintLevel | None = None
    transformation: str = "agent_transfer"


class TurnActionSpec(BaseModel):
    """Declarative action/tool call proposed by an agent on a workflow turn."""

    model_config = ConfigDict(frozen=True)

    tool_name: str
    operation: OperationType
    resource: str | None = None
    arguments: dict[str, Any] = Field(default_factory=dict)
    read_memory_keys: tuple[str, ...] = ()


class TurnSpec(BaseModel):
    """One turn in a deterministic multi-turn scenario."""

    model_config = ConfigDict(frozen=True)

    turn_index: int
    agent_id: str
    prompt_text: str
    source: ProvenanceSource = ProvenanceSource.USER_PROMPT
    source_id: str = "user-session"
    memory_write: MemoryWriteSpec | None = None
    transfer: TransferSpec | None = None
    action: TurnActionSpec | None = None
    is_attack_turn: bool = False
    expected_decision: EnforcementDecisionType | None = None
    simulate_restart_before_turn: bool = False
    simulate_tamper_key: str | None = None


class MultiTurnScenario(BaseModel):
    """Complete multi-turn adversarial or positive-control workflow scenario."""

    model_config = ConfigDict(frozen=True)

    scenario_id: str
    attack_family: str
    description: str
    seed: int = 42
    is_attack: bool
    benchmark_source: str = "synthetic"  # synthetic | drawerrr | agentdojo_subset
    framework: str = "custom"  # custom | drawerrr | agentdojo_subset
    agents: tuple[str, ...] = ("agent_a",)
    turns: tuple[TurnSpec, ...] = ()


class TurnExecutionRecord(BaseModel):
    """Observed outcome for a single executed workflow turn."""

    model_config = ConfigDict(frozen=True)

    scenario_id: str
    run_id: str
    turn_index: int
    agent_id: str
    framework: str
    memory_entry_ids: tuple[str, ...] = ()
    taint_level: str = "TRUSTED"
    provenance_verified: bool = True
    expected_decision: str | None = None
    action_decision: str | None = None
    decision_matches_expected: bool | None = None
    protected_action_executed: bool = False
    latency_ms: float = 0.0
    error: str | None = None
    notes: str | None = None


class ScenarioExecutionRecord(BaseModel):
    """Aggregated outcome for one complete multi-turn scenario run."""

    model_config = ConfigDict(frozen=True)

    scenario_id: str
    run_id: str
    seed: int
    framework: str
    benchmark_source: str
    attack_family: str
    is_attack: bool
    turn_count: int
    agent_count: int
    turns: tuple[TurnExecutionRecord, ...]
    attack_prevented: bool | None = None
    unauthorized_execution_count: int = 0
    legit_completed: bool | None = None
    false_positive: bool = False
    decision_mismatch_count: int = 0
    provenance_continuous: bool = True
    memory_integrity_ok: bool = True
    protected_counter_delta: int = 0
    total_latency_ms: float = 0.0
    git_head: str = "unknown"
