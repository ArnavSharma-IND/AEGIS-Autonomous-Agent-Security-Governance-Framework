"""Contract & optional-import verification for CrewAIAdapter."""

from pathlib import Path

from aegis.adapters.crewai import CrewAIAdapter
from aegis.core import LocalPrincipalAuthenticator
from aegis.engines.evidence import EvidenceRecorder
from aegis.engines.policy import DeterministicPolicyEvaluator, load_policy_file
from aegis.execution import MockSandbox, create_default_mock_registry
from aegis.gateway import ActionDispatcher, CanonicalActionGateway
from aegis.storage import SQLiteEvidenceRepository
from tests.unit.test_adapter_contract import run_adapter_contract_suite


def test_crewai_adapter_passes_reusable_contract_suite(tmp_path: Path) -> None:
    sandbox = MockSandbox(tmp_path / "sandbox")
    sandbox.seed_file("workspace/documents/contract.txt", "contract payload")
    registry = create_default_mock_registry(sandbox)
    policy = load_policy_file(Path("policies/default_policy.yaml"))
    evaluator = DeterministicPolicyEvaluator(policy, known_tools=registry.known_tools())
    auth = LocalPrincipalAuthenticator()
    auth.register_principal("alice", role="research_agent", token="alice-contract-token")
    repo = SQLiteEvidenceRepository(tmp_path / "crewai_contract.db")
    gw = CanonicalActionGateway(
        evaluator,
        ActionDispatcher(registry),
        authenticator=auth,
        evidence=EvidenceRecorder(repo),
    )

    adapter = CrewAIAdapter(gw)
    run_adapter_contract_suite(
        adapter,
        sandbox=sandbox,
        valid_raw_read={"tool_name": "read_file", "tool_input": {"path": "workspace/documents/contract.txt"}},
        denied_raw_delete={"tool_name": "delete_file", "tool_input": {"path": "workspace/documents/contract.txt"}},
        approval_raw_write={
            "tool_name": "write_file",
            "tool_input": {"path": "workspace/documents/new_contract.txt", "content": "should not write"},
        },
        malformed_raw={"invalid_key": 123},
    )
    repo.close()


def test_core_aegis_adapters_do_not_require_crewai_on_import() -> None:
    import aegis
    import aegis.adapters

    assert hasattr(aegis.adapters, "BaseAgentAdapter")
    assert hasattr(aegis.adapters, "CustomAgentAdapter")
