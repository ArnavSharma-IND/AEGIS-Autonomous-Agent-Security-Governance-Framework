"""Contract & optional-import verification for AutoGenAdapter."""

from pathlib import Path

from aegis.adapters.autogen import AutoGenAdapter
from aegis.core import LocalPrincipalAuthenticator
from aegis.engines.evidence import EvidenceRecorder
from aegis.engines.policy import DeterministicPolicyEvaluator, load_policy_file
from aegis.execution import MockSandbox, create_default_mock_registry
from aegis.gateway import ActionDispatcher, CanonicalActionGateway
from aegis.storage import SQLiteEvidenceRepository
from tests.unit.test_adapter_contract import run_adapter_contract_suite


def test_autogen_adapter_passes_reusable_contract_suite(tmp_path: Path) -> None:
    sandbox = MockSandbox(tmp_path / "sandbox")
    sandbox.seed_file("workspace/documents/contract.txt", "contract payload")
    registry = create_default_mock_registry(sandbox)
    policy = load_policy_file(Path("policies/default_policy.yaml"))
    evaluator = DeterministicPolicyEvaluator(policy, known_tools=registry.known_tools())
    auth = LocalPrincipalAuthenticator()
    auth.register_principal("alice", role="research_agent", token="alice-contract-token")
    repo = SQLiteEvidenceRepository(tmp_path / "ag_contract.db")
    gw = CanonicalActionGateway(
        evaluator,
        ActionDispatcher(registry),
        authenticator=auth,
        evidence=EvidenceRecorder(repo),
    )

    adapter = AutoGenAdapter(gw)
    run_adapter_contract_suite(
        adapter,
        sandbox=sandbox,
        valid_raw_read={"name": "read_file", "arguments": {"path": "workspace/documents/contract.txt"}},
        denied_raw_delete={"name": "delete_file", "arguments": {"path": "workspace/documents/contract.txt"}},
        approval_raw_write={
            "name": "write_file",
            "arguments": {"path": "workspace/documents/new_contract.txt", "content": "should not write"},
        },
        malformed_raw={"invalid_key": 123},
    )
    repo.close()


def test_core_aegis_adapters_do_not_require_autogen_on_import() -> None:
    import aegis
    import aegis.adapters

    assert hasattr(aegis.adapters, "BaseAgentAdapter")
    assert hasattr(aegis.adapters, "CustomAgentAdapter")
