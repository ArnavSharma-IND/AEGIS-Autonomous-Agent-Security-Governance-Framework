"""Shared cross-framework scenario models and canonical comparison contracts."""

from dataclasses import dataclass, field
from typing import Any

from aegis.core.enums import OperationType
from aegis.core.identity import DelegationHop
from aegis.core.provenance import ProvenanceRecord
from aegis.engines.risk.thresholds import RiskThresholds


@dataclass(frozen=True, slots=True)
class CrossFrameworkScenario:
    """Common scenario definition evaluated identically across all 4 adapters."""

    scenario_id: str
    category: str
    description: str
    tool_name: str
    operation: OperationType
    resource: str | None
    arguments: dict[str, Any] = field(default_factory=dict)
    agent_id: str = "cf-agent-1"
    principal_id: str = "alice"
    principal_role: str = "research_agent"
    provenance: ProvenanceRecord = field(default_factory=ProvenanceRecord)
    delegation_chain: list[DelegationHop] = field(default_factory=list)
    simulate_approval: bool = False
    simulate_discrepancy: bool = False
    risk_thresholds: RiskThresholds | None = None
    expected_decision: str = "ALLOW"
    expected_executed: bool = True
    expected_verified: bool = True
