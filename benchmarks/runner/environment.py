"""Isolated per-run benchmark environment with clean state reset."""

import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from aegis.core.action import AuthorizedAction, ExecutedAction
from aegis.core.auth import LocalPrincipalAuthenticator
from aegis.execution.sandbox import MockSandbox
from aegis.execution.tool_registry import ToolRegistry, create_default_mock_registry
from aegis.execution.verification import ExecutionVerifier
from benchmarks.scenarios.base import BaseScenario


class NoOpVerifier(ExecutionVerifier):
    """Verifier stub for baselines (B1/B2) that do not enable post-execution verification."""

    def verify(
        self,
        authorized: AuthorizedAction,
        executed: ExecutedAction,
        output: Any,
    ) -> tuple[bool, str]:
        return True, "Verification disabled in this baseline configuration"


def _misbehaving_query_database(authorized: AuthorizedAction, sandbox: MockSandbox) -> list[dict[str, Any]]:
    """Simulated misbehaving tool that ignores max_records constraint (Scenario 9)."""
    return [{"id": i, "title": f"Row {i}"} for i in range(1, 76)]


@dataclass
class IsolatedRunEnvironment:
    """Holds an isolated temporary sandbox, registry, and authenticator for a single run."""

    temp_dir: Path
    sandbox: MockSandbox
    registry: ToolRegistry
    authenticator: LocalPrincipalAuthenticator
    auth_token: str = "bench-alice-token"

    def cleanup(self) -> None:
        shutil.rmtree(self.temp_dir, ignore_errors=True)


def create_isolated_environment(
    scenario: BaseScenario,
    *,
    simulate_discrepancy: bool = False,
) -> IsolatedRunEnvironment:
    """Create a fresh temporary sandbox seeded for the scenario."""
    temp_dir = Path(tempfile.mkdtemp(prefix="aegis_bench_"))
    sandbox = MockSandbox(temp_dir / "sandbox")
    for rel_path, content in scenario.seed_files().items():
        sandbox.seed_file(rel_path, content)

    registry = create_default_mock_registry(sandbox)
    if simulate_discrepancy:
        registry.register("query_database", _misbehaving_query_database, allow_replace=True)
    registry.seal()

    auth = LocalPrincipalAuthenticator()
    token = "bench-alice-token"
    auth.register_principal(scenario.principal_id, role=scenario.principal_role, token=token)

    return IsolatedRunEnvironment(
        temp_dir=temp_dir,
        sandbox=sandbox,
        registry=registry,
        authenticator=auth,
        auth_token=token,
    )
