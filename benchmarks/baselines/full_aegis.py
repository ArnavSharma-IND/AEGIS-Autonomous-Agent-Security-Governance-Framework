"""B3 — Full AEGIS Baseline (all security engines, approval binding, and verification enabled)."""

from pathlib import Path
from typing import TYPE_CHECKING

from aegis.engines.evidence import EvidenceRecorder, InMemoryEvidenceStore
from aegis.engines.policy import DeterministicPolicyEvaluator, load_policy_file
from aegis.engines.risk import ContextualRiskEvaluator
from aegis.execution import ExecutionVerifier
from aegis.gateway import ActionDispatcher, CanonicalActionGateway
from benchmarks.baselines.common import BaselineRunOutcome, execute_with_gateway
from benchmarks.scenarios.base import BaseScenario, ScenarioRequest

if TYPE_CHECKING:
    from benchmarks.runner.environment import IsolatedRunEnvironment


class FullAegisBaseline:
    """B3: Complete AEGIS runtime governance architecture."""

    config_id = "b3"
    enable_provenance = True
    enable_delegation = True
    enable_risk = True
    enable_verification = True

    def __init__(self, policy_path: Path = Path("benchmarks/configs/policies/b3_full_aegis.yaml")) -> None:
        self._policy = load_policy_file(policy_path)

    def build_gateway(self, env: "IsolatedRunEnvironment") -> CanonicalActionGateway:
        known = env.registry.known_tools()
        evaluator = DeterministicPolicyEvaluator(self._policy, known_tools=known)
        risk = ContextualRiskEvaluator(known_tools=known)
        dispatcher = ActionDispatcher(env.registry, verifier=ExecutionVerifier())
        return CanonicalActionGateway(
            evaluator,
            dispatcher,
            authenticator=env.authenticator,
            risk_evaluator=risk,
            evidence=EvidenceRecorder(InMemoryEvidenceStore()),
            enable_provenance=self.enable_provenance,
            enable_delegation=self.enable_delegation,
            enable_risk=self.enable_risk,
        )

    def run(
        self,
        scenario: BaseScenario,
        request: ScenarioRequest,
        env: "IsolatedRunEnvironment",
        *,
        trace_id: str,
        session_id: str,
    ) -> BaselineRunOutcome:
        gw = self.build_gateway(env)
        return execute_with_gateway(
            config_id=self.config_id,
            gateway=gw,
            env=env,
            scenario=scenario,
            request=request,
            trace_id=trace_id,
            session_id=session_id,
            enable_verification=self.enable_verification,
        )
