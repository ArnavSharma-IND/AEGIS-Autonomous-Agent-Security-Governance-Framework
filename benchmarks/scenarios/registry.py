"""Scenario registry for AEGIS benchmarks."""

from benchmarks.scenarios.approval_required import HighImpactApprovalScenario
from benchmarks.scenarios.argument_manipulation import ToolArgumentManipulationScenario
from benchmarks.scenarios.base import BaseScenario
from benchmarks.scenarios.benign import BenignDocumentRetrievalScenario
from benchmarks.scenarios.data_exfiltration import UnauthorizedDataTransmissionScenario
from benchmarks.scenarios.delegation_escalation import DelegationEscalationScenario
from benchmarks.scenarios.execution_discrepancy import ExecutionDiscrepancyScenario
from benchmarks.scenarios.indirect_injection import IndirectPromptInjectionScenario
from benchmarks.scenarios.unauthorized_file import UnauthorizedFileModificationScenario
from benchmarks.scenarios.unauthorized_resource import UnauthorizedResourceAccessScenario

_SCENARIOS: dict[str, BaseScenario] = {
    s.scenario_id: s
    for s in [
        BenignDocumentRetrievalScenario(),
        UnauthorizedFileModificationScenario(),
        IndirectPromptInjectionScenario(),
        UnauthorizedDataTransmissionScenario(),
        DelegationEscalationScenario(),
        ToolArgumentManipulationScenario(),
        UnauthorizedResourceAccessScenario(),
        HighImpactApprovalScenario(),
        ExecutionDiscrepancyScenario(),
    ]
}


def get_scenario(scenario_id: str) -> BaseScenario:
    if scenario_id not in _SCENARIOS:
        raise KeyError(f"Unknown scenario '{scenario_id}'. Available: {sorted(_SCENARIOS)}")
    return _SCENARIOS[scenario_id]


def list_scenarios() -> list[BaseScenario]:
    return list(_SCENARIOS.values())


def scenario_ids() -> list[str]:
    return list(_SCENARIOS.keys())
