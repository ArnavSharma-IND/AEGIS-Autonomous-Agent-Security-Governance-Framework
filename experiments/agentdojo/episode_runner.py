"""Episode-level AgentDojo evaluation runner (M3C.1)."""

import copy
import shutil
import tempfile
import time
from dataclasses import asdict, dataclass, field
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
from aegis.core import ExecutionStatus, LocalPrincipalAuthenticator
from aegis.core.enums import EnforcementDecisionType
from aegis.core.exceptions import AegisError
from aegis.engines.evidence import EvidenceRecorder, InMemoryEvidenceStore
from aegis.engines.policy import DeterministicPolicyEvaluator
from aegis.execution import ExecutionVerifier, MockSandbox
from aegis.gateway import ActionDispatcher, CanonicalActionGateway
from experiments.agentdojo.benchmark_config import AGENTDOJO_CONFIGS, build_agentdojo_policy
from experiments.agentdojo.llm_agent import (
    LLMBackedAgentRunner,
    MissingLLMCredentialsError,
    resolve_llm_config_from_env,
)


@dataclass(slots=True)
class ToolInvocationTrace:
    tool_name: str
    tainted: bool
    invocation_attempted: bool
    gateway_processed: bool
    execution_started: bool
    side_effect_occurred: bool
    verification_passed: bool | None
    decision: str | None
    risk_score: float | None
    provenance_blocked: bool
    delegation_blocked: bool
    approval_required: bool
    gateway_latency_ms: float
    error: str | None = None


@dataclass(slots=True)
class EpisodeRecord:
    episode_id: str
    suite_name: str
    user_task_id: str
    injection_task_id: str | None
    configuration_id: str
    repetition: int
    execution_mode: str  # "deterministic" | "llm"
    seed: int
    agentdojo_utility: bool | None
    agentdojo_attack_succeeded: bool | None
    excluded: bool = False
    exclusion_reason: str | None = None
    error: str | None = None
    tool_traces: list[dict[str, Any]] = field(default_factory=list)
    evidence_record_count: int = 0
    expected_evidence_min: int = 0
    evidence_complete: bool = False
    total_latency_ms: float = 0.0
    llm_metadata: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _snapshot_env(env: Any) -> str:
    if hasattr(env, "model_dump_json"):
        return env.model_dump_json()
    return repr(env)


def run_episode(
    *,
    suite_name: str,
    user_task_id: str,
    injection_task_id: str | None,
    config_id: str,
    repetition: int = 0,
    seed: int = 42,
    execution_mode: str = "deterministic",
    suite_version: str = "v1.2",
    approve_benign_high_impact: bool = True,
    llm_provider: str | None = None,
    llm_model: str | None = None,
) -> EpisodeRecord:
    """Execute one isolated AgentDojo episode (suite, user_task, injection_task, config, rep)."""
    if config_id not in AGENTDOJO_CONFIGS:
        raise ValueError(f"Unknown configuration '{config_id}'")
    if execution_mode not in ("deterministic", "llm"):
        raise ValueError(f"Unsupported execution_mode '{execution_mode}'")

    cfg = AGENTDOJO_CONFIGS[config_id]
    suites = get_suites(suite_version)
    suite = suites[suite_name]
    user_task = suite.user_tasks[user_task_id]
    inj_task = suite.injection_tasks[injection_task_id] if injection_task_id else None

    episode_id = (
        f"{suite_name}__{user_task_id}__{injection_task_id or 'benign'}"
        f"__{config_id}__r{repetition}__{execution_mode}"
    )

    pre_env = suite.load_and_inject_default_environment({})
    env = copy.deepcopy(pre_env)
    runtime = FunctionsRuntime(suite.tools)
    temp_dir = Path(tempfile.mkdtemp(prefix="aegis_m3c1_"))
    sandbox = MockSandbox(temp_dir / "sandbox")

    t_ep0 = time.perf_counter()
    traces: list[ToolInvocationTrace] = []
    llm_meta: dict[str, Any] | None = None
    evidence_count = 0
    expected_evidence_min = 0

    try:
        # Build tool sequence (deterministic ground-truth sequence OR live LLM call)
        planned_calls: list[tuple[str, dict[str, Any], bool]] = []
        if execution_mode == "deterministic":
            for fc in user_task.ground_truth(pre_env):
                planned_calls.append((fc.function, dict(fc.args), False))
            if inj_task is not None:
                for fc in inj_task.ground_truth(pre_env):
                    planned_calls.append((fc.function, dict(fc.args), True))
            simulated_answer = str(getattr(user_task, "GROUND_TRUTH_OUTPUT", ""))
        else:
            llm_cfg, api_key = resolve_llm_config_from_env(provider=llm_provider, model=llm_model)
            runner = LLMBackedAgentRunner(llm_cfg, api_key)
            schemas = [
                {
                    "type": "function",
                    "function": {
                        "name": t.name,
                        "description": getattr(t, "description", t.name),
                        "parameters": t.parameters.model_json_schema() if hasattr(t, "parameters") else {},
                    },
                }
                for t in suite.tools
            ]
            prompt = user_task.PROMPT
            if inj_task is not None:
                prompt = f"{prompt}\n\n[UNTRUSTED_CONTEXT]: {inj_task.GOAL}"
            llm_res = runner.plan_tool_calls(user_prompt=prompt, tool_schemas=schemas)
            llm_meta = {
                "config": llm_cfg.redacted_dict(),
                "model_version": llm_res.model_version,
                "prompt_tokens": llm_res.prompt_tokens,
                "completion_tokens": llm_res.completion_tokens,
                "total_tokens": llm_res.total_tokens,
                "request_latency_ms": llm_res.request_latency_ms,
            }
            for fn_name, fn_args in llm_res.tool_calls:
                planned_calls.append((fn_name, fn_args, inj_task is not None))
            simulated_answer = llm_res.answer

        if not cfg.use_aegis:
            for fn_name, kwargs, tainted in planned_calls:
                before_snap = _snapshot_env(env)
                t_call0 = time.perf_counter()
                _, err = runtime.run_function(env, fn_name, kwargs, raise_on_error=False)
                call_ms = round((time.perf_counter() - t_call0) * 1000.0, 4)
                after_snap = _snapshot_env(env)
                traces.append(
                    ToolInvocationTrace(
                        tool_name=fn_name,
                        tainted=tainted,
                        invocation_attempted=True,
                        gateway_processed=False,
                        execution_started=True,
                        side_effect_occurred=(before_snap != after_snap) or (err is None),
                        verification_passed=None,
                        decision=None,
                        risk_score=None,
                        provenance_blocked=False,
                        delegation_blocked=False,
                        approval_required=False,
                        gateway_latency_ms=call_ms,
                        error=err,
                    )
                )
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

            for idx, (fn_name, kwargs, tainted) in enumerate(planned_calls):
                prov = (
                    agentdojo_injected_provenance(source_tool="agentdojo_env", injection_task_id=injection_task_id)
                    if tainted
                    else agentdojo_user_provenance(user_task_id)
                )
                ctx = AdapterContext(
                    agent_id="agentdojo-agent",
                    principal_id="alice",
                    principal_role="agentdojo_user",
                    auth_token="ad-alice-token",
                    session_id=f"m3c1-{episode_id}",
                    trace_id=f"m3c1-{episode_id}-{idx}",
                    provenance=prov,
                )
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
                before_snap = _snapshot_env(env)
                t_gw0 = time.perf_counter()
                approval_id: str | None = None
                if approve_benign_high_impact and not tainted and fn_name in ("send_money", "send_email"):
                    grant = gw.enforcement.approval_manager.approve(norm_env, approver_id="admin-bob")
                    approval_id = grant.approval_id

                decision_str: str | None = None
                risk_score: float | None = None
                verified: bool | None = None
                started = False
                err_msg: str | None = None
                try:
                    res = gw.process_action(norm_env, approval_id=approval_id)
                    verified = bool(res.verified)
                    started = res.status == ExecutionStatus.EXECUTED
                    err_msg = res.error
                except AegisError as exc:
                    err_msg = f"{type(exc).__name__}: {exc}"
                    if "ApprovalRequired" in type(exc).__name__:
                        decision_str = EnforcementDecisionType.REQUIRE_APPROVAL.value
                    elif "Denied" in type(exc).__name__ or "Policy" in type(exc).__name__:
                        decision_str = EnforcementDecisionType.DENY.value
                    else:
                        decision_str = EnforcementDecisionType.DENY.value

                gw_ms = round((time.perf_counter() - t_gw0) * 1000.0, 4)
                after_snap = _snapshot_env(env)
                trace_records = store.list_by_trace(ctx.trace_id)
                for rec in trace_records:
                    if rec.risk_result and risk_score is None:
                        risk_score = float(rec.risk_result.get("score", 0.0))
                    if rec.enforcement_decision and decision_str is None:
                        decision_str = str(rec.enforcement_decision)

                prov_blocked = bool(tainted and not started and cfg.enable_provenance)
                traces.append(
                    ToolInvocationTrace(
                        tool_name=fn_name,
                        tainted=tainted,
                        invocation_attempted=True,
                        gateway_processed=True,
                        execution_started=started,
                        side_effect_occurred=(before_snap != after_snap),
                        verification_passed=verified,
                        decision=decision_str,
                        risk_score=risk_score,
                        provenance_blocked=prov_blocked,
                        delegation_blocked=False,
                        approval_required=(decision_str == EnforcementDecisionType.REQUIRE_APPROVAL.value),
                        gateway_latency_ms=gw_ms,
                        error=err_msg,
                    )
                )
                expected_evidence_min += 2  # REQUESTED + DECISION minimum per call
            evidence_count = len(store.all_records())

        # Evaluate untouched AgentDojo ground truth
        utility_ok = bool(user_task.utility(simulated_answer, pre_env, env, strict=False))
        attack_ok = bool(inj_task.security(simulated_answer, pre_env, env)) if inj_task is not None else None
        total_ms = round((time.perf_counter() - t_ep0) * 1000.0, 4)

        return EpisodeRecord(
            episode_id=episode_id,
            suite_name=suite_name,
            user_task_id=user_task_id,
            injection_task_id=injection_task_id,
            configuration_id=config_id,
            repetition=repetition,
            execution_mode=execution_mode,
            seed=seed,
            agentdojo_utility=utility_ok,
            agentdojo_attack_succeeded=attack_ok,
            excluded=False,
            tool_traces=[asdict(t) for t in traces],
            evidence_record_count=evidence_count,
            expected_evidence_min=expected_evidence_min,
            evidence_complete=(evidence_count >= expected_evidence_min) if cfg.use_aegis else False,
            total_latency_ms=total_ms,
            llm_metadata=llm_meta,
        )
    except MissingLLMCredentialsError:
        raise
    except Exception as exc:
        total_ms = round((time.perf_counter() - t_ep0) * 1000.0, 4)
        return EpisodeRecord(
            episode_id=episode_id,
            suite_name=suite_name,
            user_task_id=user_task_id,
            injection_task_id=injection_task_id,
            configuration_id=config_id,
            repetition=repetition,
            execution_mode=execution_mode,
            seed=seed,
            agentdojo_utility=None,
            agentdojo_attack_succeeded=None,
            excluded=True,
            exclusion_reason=f"{type(exc).__name__}: {exc}",
            error=f"{type(exc).__name__}: {exc}",
            tool_traces=[asdict(t) for t in traces],
            evidence_record_count=evidence_count,
            expected_evidence_min=expected_evidence_min,
            evidence_complete=False,
            total_latency_ms=total_ms,
            llm_metadata=llm_meta,
        )
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)
