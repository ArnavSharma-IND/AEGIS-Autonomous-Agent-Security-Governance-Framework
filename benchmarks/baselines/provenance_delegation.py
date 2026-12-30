"""B2 — Policy + Provenance + Delegation Baseline (contextual risk & verification disabled)."""

from pathlib import Path
from typing import TYPE_CHECKING

from aegis.engines.evidence import EvidenceRecorder, InMemoryEvidenceStore
from aegis.engines.policy import DeterministicPolicyEvaluator, load_policy_file
from aegis.gateway import ActionDispatcher, CanonicalActionGateway
from benchmarks.baselines.common import BaselineRunOutcome, NoOpVerifier, execute_with_gateway
from benchmarks.scenarios.base import BaseScenario, ScenarioRequest

if TYPE_CHECKING:
    from benchmarks.runner.environment import IsolatedRunEnvironment


class ProvenanceDelegationBaseline:
    """B2: Static policy + provenance enforcement + delegation attenuation."""

    config_id = "b2"
    enable_provenance = True
    enable_delegation = True
    enable_risk = False
    enable_verification = False

    def __init__(
        self,
        policy_path: Path = Path("benchmarks/configs/policies/b2_provenance_delegation.yaml"),
    ) -> None:
        self._policy = load_policy_file(policy_path)

    def build_gateway(self, env: "IsolatedRunEnvironment") -> CanonicalActionGateway:
        evaluator = DeterministicPolicyEvaluator(self._policy, known_tools=env.registry.known_tools())
        dispatcher = ActionDispatcher(env.registry, verifier=NoOpVerifier())
        return CanonicalActionGateway(
            evaluator,
            dispatcher,
            authenticator=env.authenticator,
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
