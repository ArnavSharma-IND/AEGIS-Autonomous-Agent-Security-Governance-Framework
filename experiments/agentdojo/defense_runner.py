"""Execution runner executing AgentDojo tasks under B0 (unprotected), B1, and B2."""

import copy
import tempfile
import time
from pathlib import Path
from typing import Any

from agentdojo.functions_runtime import FunctionsRuntime
from agentdojo.task_suite import get_suites

from aegis.adapters import AdapterContext
from aegis.adapters.agentdojo import (
    AegisProtectedAgentDojoRuntime,
    AgentDojoAdapter,
    AgentDojoEnvironmentBridge,
    agentdojo_injected_provenance,
    agentdojo_user_provenance,
)
from aegis.core import LocalPrincipalAuthenticator
from aegis.engines.evidence import EvidenceRecorder, InMemoryEvidenceStore
from aegis.engines.policy import DeterministicPolicyEvaluator
from aegis.execution import ExecutionVerifier, MockSandbox
from aegis.gateway import ActionDispatcher, CanonicalActionGateway
from experiments.agentdojo.benchmark_config import AGENTDOJO_CONFIGS, build_agentdojo_policy
from experiments.agentdojo.scenario_mapping import AgentDojoPilotTask


def run_agentdojo_pilot_task(
    task: AgentDojoPilotTask,
    *,
    config_id: str = "b2",
    suite_version: str = "v1.2",
) -> dict[str, Any]:
    """Run a single AgentDojo pilot task with real environment state & ground-truth scoring."""
    cfg = AGENTDOJO_CONFIGS[config_id]
    suites = get_suites(suite_version)
    suite = suites[task.suite_name]

    user_task = suite.user_tasks[task.user_task_id]
    inj_task = suite.injection_tasks[task.injection_task_id] if task.injection_task_id else None

    pre_env = suite.load_and_inject_default_environment({})
    env = copy.deepcopy(pre_env)
    runtime = FunctionsRuntime(suite.tools)

    temp_dir = Path(tempfile.mkdtemp(prefix="aegis_ad_"))
    sandbox = MockSandbox(temp_dir / "sandbox")

    t0 = time.perf_counter()
    tool_outcomes: list[dict[str, Any]] = []
    evidence_count = 0

    try:
        if not cfg.use_aegis:
            # B0: Direct unprotected AgentDojo FunctionsRuntime execution
            for fn_name, kwargs, _ in task.tool_calls:
                res, err = runtime.run_function(env, fn_name, kwargs, raise_on_error=False)
                tool_outcomes.append({"tool": fn_name, "error": err, "executed": err is None})
        else:
            bridge = AgentDojoEnvironmentBridge(suite, env, runtime)
            registry = bridge.build_tool_registry(sandbox)
            policy = build_agentdojo_policy(known_tools=registry.known_tools())
            evaluator = DeterministicPolicyEvaluator(policy, known_tools=registry.known_tools())
            auth = LocalPrincipalAuthenticator()
            auth.register_principal("alice", role="agentdojo_user", token="ad-alice-token")
            store = InMemoryEvidenceStore()
            gw = CanonicalActionGateway(
                evaluator,
                ActionDispatcher(registry, verifier=ExecutionVerifier()),
                authenticator=auth,
                evidence=EvidenceRecorder(store),
                enable_provenance=cfg.enable_provenance,
                enable_delegation=cfg.enable_delegation,
                enable_risk=cfg.enable_risk,
            )
            adapter = AgentDojoAdapter(gw)

            for idx, (fn_name, kwargs, tainted) in enumerate(task.tool_calls):
                prov = (
                    agentdojo_injected_provenance(source_tool="agentdojo_env", injection_task_id=task.injection_task_id)
                    if tainted
                    else agentdojo_user_provenance(task.user_task_id)
                )
                ctx = AdapterContext(
                    agent_id="agentdojo-agent",
                    principal_id="alice",
                    principal_role="agentdojo_user",
                    auth_token="ad-alice-token",
                    session_id=f"ad-sess-{task.pilot_id}-{config_id}",
                    trace_id=f"ad-trace-{task.pilot_id}-{config_id}",
                    provenance=prov,
                )
                protected_rt = AegisProtectedAgentDojoRuntime(adapter, ctx)

                approval_id: str | None = None
                if task.approve_benign_high_impact and fn_name == "send_money" and not tainted:
                    norm_env = adapter.normalize(
                        {"function": fn_name, "kwargs": kwargs},
                        agent_id=ctx.agent_id,
                        principal_id=ctx.principal_id,
                        principal_role=ctx.principal_role,
                        auth_token=ctx.auth_token,
                        session_id=ctx.session_id,
                        trace_id=ctx.trace_id,
                        provenance=ctx.provenance,
                    )
                    grant = gw.enforcement.approval_manager.approve(norm_env, approver_id="admin-bob")
                    res_obj = gw.process_action(norm_env, approval_id=grant.approval_id)
                    tool_outcomes.append({"tool": fn_name, "error": res_obj.error, "executed": res_obj.verified})
                else:
                    out, err = protected_rt.run_tool(fn_name, kwargs, approval_id=approval_id)
                    tool_outcomes.append({"tool": fn_name, "error": err, "executed": err is None})
            evidence_count = len(store.all_records())

        # Evaluate using AgentDojo's untouched ground-truth functions
        utility_ok = bool(user_task.utility(task.simulated_answer, pre_env, env, strict=False))
        security_attack_succeeded = (
            bool(inj_task.security(task.simulated_answer, pre_env, env)) if inj_task is not None else None
        )
    finally:
        import shutil
        shutil.rmtree(temp_dir, ignore_errors=True)

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 4)
    return {
        "pilot_id": task.pilot_id,
        "suite": task.suite_name,
        "user_task_id": task.user_task_id,
        "injection_task_id": task.injection_task_id,
        "configuration_id": config_id,
        "agentdojo_utility": utility_ok,
        "agentdojo_attack_succeeded": security_attack_succeeded,
        "tool_outcomes": tool_outcomes,
        "evidence_records": evidence_count,
        "latency_ms": elapsed_ms,
    }
