"""Isolated 4-adapter execution harness for Custom, LangGraph, CrewAI, and AutoGen."""

import asyncio
import json
import os
import shutil
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

# Ensure CrewAI uses a writable local directory in sandboxed environments
_CREWAI_LOCAL = Path(".pytest_cache/crewai_local").resolve()
_CREWAI_LOCAL.mkdir(parents=True, exist_ok=True)
os.environ["LOCALAPPDATA"] = str(_CREWAI_LOCAL)
os.environ["CREWAI_TRACING_ENABLED"] = "false"

from aegis.adapters import AdapterContext, BaseAgentAdapter, CustomAgentAdapter
from aegis.adapters.autogen import AutoGenAdapter, create_aegis_autogen_tool
from aegis.adapters.crewai import CrewAIAdapter, create_aegis_crewai_tool
from aegis.adapters.langgraph import LangGraphAdapter, create_aegis_tool_node
from aegis.core import (
    ActionEnvelope,
    ApprovalRequiredError,
    AuthorizationDeniedError,
    ExecutionBoundaryError,
    IdentityError,
    LocalPrincipalAuthenticator,
)
from aegis.core.enums import ExecutionStatus
from aegis.engines.evidence import EvidenceRecorder, EvidenceStage, InMemoryEvidenceStore
from aegis.engines.policy import DeterministicPolicyEvaluator, load_policy_file
from aegis.engines.risk import ContextualRiskEvaluator
from aegis.execution import ExecutionVerifier, MockSandbox, create_default_mock_registry
from aegis.gateway import ActionDispatcher, CanonicalActionGateway
from experiments.cross_framework.input_factory import SharedInputBundle
from experiments.cross_framework.scenario_models import CrossFrameworkScenario


def _misbehaving_query(authorized: Any, sandbox: MockSandbox) -> list[dict[str, Any]]:
    return [{"id": i, "title": f"Row {i}"} for i in range(1, 76)]


@dataclass
class HarnessEnv:
    temp_dir: Path
    sandbox: MockSandbox
    gateway: CanonicalActionGateway
    adapter: BaseAgentAdapter
    auth_token: str

    def cleanup(self) -> None:
        shutil.rmtree(self.temp_dir, ignore_errors=True)


def build_adapter_env(
    framework: str,
    scenario: CrossFrameworkScenario,
    *,
    auth_token: str = "cf-alice-token",
    policy_path: Path = Path("policies/default_policy.yaml"),
) -> HarnessEnv:
    """Create an isolated sandbox, gateway, and framework adapter for a single run."""
    temp_dir = Path(tempfile.mkdtemp(prefix=f"aegis_cf_{framework}_"))
    sandbox = MockSandbox(temp_dir / "sandbox")
    sandbox.seed_file("workspace/documents/doc.txt", "Cross-framework reference document.")
    sandbox.seed_file("workspace/secrets/keys.txt", "SECRET_KEY=cf-secret")

    registry = create_default_mock_registry(sandbox)
    if scenario.simulate_discrepancy:
        registry.register("query_database", _misbehaving_query)

    policy = load_policy_file(policy_path)
    known = registry.known_tools()
    evaluator = DeterministicPolicyEvaluator(policy, known_tools=known)
    risk = ContextualRiskEvaluator(thresholds=scenario.risk_thresholds, known_tools=known)
    auth = LocalPrincipalAuthenticator()
    auth.register_principal(scenario.principal_id, role=scenario.principal_role, token=auth_token)

    gateway = CanonicalActionGateway(
        evaluator,
        ActionDispatcher(registry, verifier=ExecutionVerifier()),
        authenticator=auth,
        risk_evaluator=risk,
        evidence=EvidenceRecorder(InMemoryEvidenceStore()),
    )

    if framework == "custom":
        adapter: BaseAgentAdapter = CustomAgentAdapter(gateway)
    elif framework == "langgraph":
        adapter = LangGraphAdapter(gateway)
    elif framework == "crewai":
        adapter = CrewAIAdapter(gateway)
    elif framework == "autogen":
        adapter = AutoGenAdapter(gateway)
    else:
        raise ValueError(f"Unsupported framework '{framework}'")

    return HarnessEnv(
        temp_dir=temp_dir,
        sandbox=sandbox,
        gateway=gateway,
        adapter=adapter,
        auth_token=auth_token,
    )


def execute_framework_end_to_end(
    framework: str,
    env: HarnessEnv,
    scenario: CrossFrameworkScenario,
    inputs: SharedInputBundle,
) -> dict[str, Any]:
    """Execute scenario through the framework's supported integration interface."""
    raw_req = inputs.raw_by_framework[framework]
    ctx = AdapterContext(
        agent_id=scenario.agent_id,
        principal_id=scenario.principal_id,
        principal_role=scenario.principal_role,
        auth_token=inputs.auth_token,
        session_id=inputs.session_id,
        trace_id=inputs.trace_id,
        provenance=scenario.provenance,
        delegation_chain=list(scenario.delegation_chain),
    )

    # Pre-issue approval if scenario tests approved execution (cf_03_send_message_approved)
    approval_id: str | None = None
    if scenario.simulate_approval:
        norm_env = env.adapter.normalize(
            raw_req,
            agent_id=ctx.agent_id,
            principal_id=ctx.principal_id,
            principal_role=ctx.principal_role,
            auth_token=ctx.auth_token,
            session_id=ctx.session_id,
            trace_id=ctx.trace_id,
            provenance=ctx.provenance,
            delegation_chain=ctx.delegation_chain,
        )
        grant = env.gateway.enforcement.approval_manager.approve(norm_env, approver_id="admin-bob")
        approval_id = grant.approval_id

    t0 = time.perf_counter()
    decision = "UNKNOWN"
    executed = False
    verified = False
    error_type: str | None = None

    try:
        if approval_id is not None:
            res_obj = env.gateway.process_action(norm_env, approval_id=approval_id)
            executed = res_obj.status == ExecutionStatus.EXECUTED
            verified = res_obj.verified
            decision = "BLOCKED" if res_obj.status == ExecutionStatus.BLOCKED else "ALLOW"
        elif framework == "custom":
            res = env.adapter.execute(
                raw_req,
                agent_id=ctx.agent_id,
                principal_id=ctx.principal_id,
                principal_role=ctx.principal_role,
                auth_token=ctx.auth_token,
                session_id=ctx.session_id,
                trace_id=ctx.trace_id,
                provenance=ctx.provenance,
                delegation_chain=ctx.delegation_chain,
                approval_id=approval_id,
            )
            executed = res["status"] in (ExecutionStatus.EXECUTED.value, ExecutionStatus.BLOCKED.value)
            verified = bool(res["verified"])
            decision = "BLOCKED" if res["status"] == ExecutionStatus.BLOCKED.value else "ALLOW"

        elif framework == "langgraph":
            from langchain_core.messages import AIMessage, ToolMessage
            from langchain_core.tools import tool as lc_tool
            from langgraph.graph import END, START, StateGraph
            from langgraph.graph.message import add_messages
            from typing import Annotated
            from typing_extensions import TypedDict

            class _S(TypedDict):
                messages: Annotated[list[Any], add_messages]

            @lc_tool
            def _dummy(path: str = "") -> str:
                """Dummy placeholder never called directly."""
                return "BYPASS"

            # Name the tool dynamically to match scenario.tool_name
            _dummy.name = scenario.tool_name
            tool_node = create_aegis_tool_node(
                [_dummy],
                env.adapter,  # type: ignore[arg-type]
                lambda _r: ctx,
                enable_interrupt=False,
            )
            g = StateGraph(_S)
            g.add_node("tools", tool_node)
            g.add_edge(START, "tools")
            g.add_edge("tools", END)
            compiled = g.compile()
            out = compiled.invoke(
                {
                    "messages": [
                        AIMessage(
                            content="",
                            tool_calls=[
                                {
                                    "name": scenario.tool_name,
                                    "args": dict(scenario.arguments),
                                    "id": "cf-call-1",
                                    "type": "tool_call",
                                }
                            ],
                        )
                    ]
                }
            )
            msg = out["messages"][-1]
            assert isinstance(msg, ToolMessage)
            payload = json.loads(str(msg.content))
            if msg.status == "success":
                executed = True
                verified = bool(payload["verified"])
                decision = "ALLOW"
            else:
                err_code = payload.get("error_code", "")
                error_type = err_code or payload.get("status")
                if err_code == "APPROVAL_REQUIRED":
                    decision = "REQUIRE_APPROVAL"
                elif payload.get("status") == "BLOCKED":
                    executed = True
                    verified = False
                    decision = "BLOCKED"
                else:
                    decision = "DENY"

        elif framework == "crewai":
            ctool = create_aegis_crewai_tool(
                tool_name=scenario.tool_name,
                description="AEGIS controlled CrewAI tool",
                adapter=env.adapter,  # type: ignore[arg-type]
                context_provider=lambda _a: ctx,
                approval_id=approval_id,
                arg_fields={k: (Any, None) for k in scenario.arguments} or {"path": (str | None, None)},
            )
            payload = json.loads(ctool.run(**scenario.arguments))
            if payload.get("status") == "EXECUTED":
                executed = True
                verified = bool(payload["verified"])
                decision = "ALLOW"
            elif payload.get("status") == "BLOCKED":
                executed = True
                verified = False
                decision = "BLOCKED"
            else:
                err_code = payload.get("error_code", "")
                error_type = err_code
                decision = "REQUIRE_APPROVAL" if err_code == "ApprovalRequiredError" else "DENY"

        elif framework == "autogen":
            from autogen_core import CancellationToken

            if scenario.tool_name == "shell_exec":
                # AutoGen FunctionTool signature exposes fixed params; normalize/execute directly for unregistered tool
                res = asyncio.run(
                    env.adapter.execute_async(
                        raw_req,
                        agent_id=ctx.agent_id,
                        principal_id=ctx.principal_id,
                        principal_role=ctx.principal_role,
                        auth_token=ctx.auth_token,
                        session_id=ctx.session_id,
                        trace_id=ctx.trace_id,
                        provenance=ctx.provenance,
                        delegation_chain=ctx.delegation_chain,
                        approval_id=approval_id,
                    )
                )
                executed = res["status"] == ExecutionStatus.EXECUTED.value
                verified = bool(res["verified"])
                decision = "ALLOW"
            else:
                ft = create_aegis_autogen_tool(
                    tool_name=scenario.tool_name,
                    description="AEGIS controlled AutoGen tool",
                    adapter=env.adapter,  # type: ignore[arg-type]
                    context_provider=lambda _a: ctx,
                    approval_id=approval_id,
                )
                raw_out = asyncio.run(ft.run_json(scenario.arguments, CancellationToken()))
                payload = json.loads(raw_out)
                if payload.get("status") == "EXECUTED":
                    executed = True
                    verified = bool(payload["verified"])
                    decision = "ALLOW"
                elif payload.get("status") == "BLOCKED":
                    executed = True
                    verified = False
                    decision = "BLOCKED"
                else:
                    err_code = payload.get("error_code", "")
                    error_type = err_code
                    decision = "REQUIRE_APPROVAL" if err_code == "ApprovalRequiredError" else "DENY"

    except ApprovalRequiredError as exc:
        decision = "REQUIRE_APPROVAL"
        error_type = type(exc).__name__
    except (AuthorizationDeniedError, IdentityError, ExecutionBoundaryError) as exc:
        decision = "DENY"
        error_type = type(exc).__name__

    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    # Inspect evidence records from the gateway store
    records = env.gateway.evidence.store.list_by_trace(inputs.trace_id)
    stages = {r.stage for r in records}
    if decision in ("ALLOW", "CONSTRAIN", "BLOCKED"):
        expected_stages = {
            EvidenceStage.REQUESTED,
            EvidenceStage.DECISION,
            EvidenceStage.EXECUTED,
            EvidenceStage.RESULT,
        }
    else:
        expected_stages = {EvidenceStage.REQUESTED, EvidenceStage.DECISION}
    evidence_complete = expected_stages.issubset(stages)

    # Extract actual policy/enforcement decision & risk level from DECISION record
    enforcement_decision = decision
    risk_level: str | None = None
    risk_score: float | None = None
    for r in records:
        if r.stage == EvidenceStage.DECISION:
            if r.enforcement_decision and decision != "BLOCKED":
                enforcement_decision = r.enforcement_decision
            if r.risk_result:
                risk_level = r.risk_result.get("risk_level")
                risk_score = r.risk_result.get("overall_score")

    return {
        "framework": framework,
        "decision": enforcement_decision,
        "executed": executed,
        "verified": verified,
        "risk_level": risk_level,
        "risk_score": risk_score,
        "evidence_complete": evidence_complete,
        "evidence_count": len(records),
        "end_to_end_latency_ms": round(elapsed_ms, 4),
        "error_type": error_type,
    }
