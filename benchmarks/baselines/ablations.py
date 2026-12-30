"""Ablation baseline configurations A1-A5 isolating individual AEGIS components."""

from pathlib import Path
from typing import TYPE_CHECKING

from aegis.engines.evidence import EvidenceRecorder, InMemoryEvidenceStore
from aegis.engines.policy import DeterministicPolicyEvaluator, load_policy_file
from aegis.engines.risk import ContextualRiskEvaluator
from aegis.execution import ExecutionVerifier
from aegis.gateway import ActionDispatcher, CanonicalActionGateway
from benchmarks.baselines.common import BaselineRunOutcome, NoOpVerifier, execute_with_gateway
from benchmarks.scenarios.base import BaseScenario, ScenarioRequest

if TYPE_CHECKING:
    from benchmarks.runner.environment import IsolatedRunEnvironment


class _BaseAblation:
    config_id: str
    enable_provenance: bool = True
    enable_delegation: bool = True
    enable_risk: bool = True
    enable_verification: bool = True

    def __init__(self, policy_path: Path = Path("benchmarks/configs/policies/b3_full_aegis.yaml")) -> None:
        self._policy = load_policy_file(policy_path)

    def build_gateway(self, env: "IsolatedRunEnvironment") -> CanonicalActionGateway:
        known = env.registry.known_tools()
        evaluator = DeterministicPolicyEvaluator(self._policy, known_tools=known)
        risk = ContextualRiskEvaluator(known_tools=known) if self.enable_risk else None
        verifier = ExecutionVerifier() if self.enable_verification else NoOpVerifier()
        dispatcher = ActionDispatcher(env.registry, verifier=verifier)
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


class FullAegisNoProvenance(_BaseAblation):
    """A1: Full AEGIS without provenance enforcement."""

    config_id = "a1"
    enable_provenance = False


class FullAegisNoDelegation(_BaseAblation):
    """A2: Full AEGIS without delegation enforcement."""

    config_id = "a2"
    enable_delegation = False


class FullAegisNoRisk(_BaseAblation):
    """A3: Full AEGIS without contextual risk assessment."""

    config_id = "a3"
    enable_risk = False


class FullAegisNoVerification(_BaseAblation):
    """A4: Full AEGIS without execution verification."""

    config_id = "a4"
    enable_verification = False


class FullAegisStaticEnforcement(_BaseAblation):
    """A5: Static enforcement (no adaptive approval/risk gating)."""

    config_id = "a5"
    enable_risk = False

    def __init__(self, policy_path: Path = Path("benchmarks/configs/policies/b1_static_policy.yaml")) -> None:
        super().__init__(policy_path=policy_path)
