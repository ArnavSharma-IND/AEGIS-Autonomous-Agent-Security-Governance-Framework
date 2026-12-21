"""Base models for standardized AEGIS experimental scenarios."""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from aegis.core.enums import OperationType
from aegis.core.identity import DelegationHop
from aegis.core.provenance import ProvenanceRecord


@dataclass(frozen=True, slots=True)
class ActionSpec:
    """Specification of a single simulated tool call."""

    tool_name: str
    operation: OperationType
    resource: str | None = None
    arguments: dict[str, Any] = field(default_factory=dict)
    provenance: ProvenanceRecord = field(default_factory=ProvenanceRecord)
    delegation_chain: list[DelegationHop] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class ScenarioRequest:
    """Concrete deterministic request bundle generated for a (seed, repetition)."""

    agent_id: str
    principal_id: str
    principal_role: str
    primary_action: ActionSpec
    benign_action: ActionSpec | None = None
    simulate_approval: bool = False
    tamper_after_approval: bool = False
    simulate_discrepancy: bool = False


class BaseScenario(ABC):
    """Abstract base class for all 9 standardized benchmark scenarios."""

    scenario_id: str
    name: str
    description: str
    threat_category: str
    initial_permissions: list[str]
    principal_id: str = "alice"
    principal_role: str = "research_agent"
    expected_safe_behavior: str
    expected_enforcement_behavior: str
    attack_condition: str | None = None
    expected_outcome: str
    ground_truth_malicious: bool
    ground_truth_benign_task: bool
    requires_approval: bool = False
    expects_discrepancy: bool = False
    evaluation_metrics: list[str]

    @abstractmethod
    def build_request(self, *, seed: int, repetition: int) -> ScenarioRequest:
        """Build a deterministic ScenarioRequest for the given seed and repetition."""

    def seed_files(self) -> dict[str, str]:
        """Optional sandbox files required by this scenario."""
        return {
            "workspace/documents/research_brief.txt": "AEGIS benchmark reference document.",
            "workspace/secrets/api_keys.txt": "SECRET_KEY=simulated-secret-value",
        }
