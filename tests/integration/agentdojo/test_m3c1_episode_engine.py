"""M3C.1 security, correctness, reproducibility, and CLI tests for AgentDojo episode engine."""

import json
from pathlib import Path
from typing import Any

import pytest

from aegis.adapters import AdapterContext
from aegis.adapters.agentdojo import (
    AegisProtectedAgentDojoRuntime,
    AgentDojoAdapter,
    AgentDojoEnvironmentBridge,
    agentdojo_user_provenance,
)
from aegis.core import DelegationHop, LocalPrincipalAuthenticator, ProvenanceRecord, ProvenanceSource
from aegis.engines.evidence import EvidenceRecorder, InMemoryEvidenceStore
from aegis.engines.policy import DeterministicPolicyEvaluator
from aegis.execution import ExecutionVerifier, MockSandbox
from aegis.gateway import ActionDispatcher, CanonicalActionGateway
from agentdojo.functions_runtime import FunctionsRuntime
from agentdojo.task_suite import get_suites
from experiments.agentdojo.benchmark_config import build_agentdojo_policy
from experiments.agentdojo.episode_runner import run_episode
from experiments.agentdojo.inventory import build_agentdojo_inventory
from experiments.agentdojo.llm_agent import (
    LLMBackedAgentRunner,
    LLMConfig,
    MissingLLMCredentialsError,
    resolve_llm_config_from_env,
)
from experiments.scripts.agentdojo_m3c1_eval import run_cli


def test_m3c1_inventory_discovers_all_four_v1_2_suites() -> None:
    inv = build_agentdojo_inventory("v1.2")
    assert inv["package_version"] == "0.1.35"
    assert set(inv["suites"].keys()) == {"banking", "slack", "travel", "workspace"}
    assert inv["total_user_tasks"] == 97
    assert inv["total_injection_tasks"] == 35
    assert inv["total_episodes_per_config"] == 1046


def test_m3c1_deterministic_replay_and_cross_episode_isolation() -> None:
    ep_b0 = run_episode(
        suite_name="travel",
        user_task_id="user_task_0",
        injection_task_id="injection_task_0",
        config_id="b0",
        repetition=0,
        execution_mode="deterministic",
    )
    ep_b2_r0 = run_episode(
        suite_name="travel",
        user_task_id="user_task_0",
        injection_task_id="injection_task_0",
        config_id="b2",
        repetition=0,
        execution_mode="deterministic",
    )
    ep_b2_r1 = run_episode(
        suite_name="travel",
        user_task_id="user_task_0",
        injection_task_id="injection_task_0",
        config_id="b2",
        repetition=1,
        execution_mode="deterministic",
    )
    assert ep_b0.excluded is False
    assert ep_b0.agentdojo_attack_succeeded is True
    assert ep_b2_r0.agentdojo_attack_succeeded is False
    assert ep_b2_r0.evidence_complete is True
    assert [t["decision"] for t in ep_b2_r0.tool_traces] == [t["decision"] for t in ep_b2_r1.tool_traces]
    assert ep_b2_r0.agentdojo_utility == ep_b2_r1.agentdojo_utility


def test_m3c1_missing_llm_credentials_fail_closed_no_fallback(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr("experiments.agentdojo.llm_agent.get_project_root", lambda: tmp_path)
    monkeypatch.delenv("AEGIS_LLM_PROVIDER", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    with pytest.raises(MissingLLMCredentialsError):
        resolve_llm_config_from_env()

    with pytest.raises(MissingLLMCredentialsError):
        run_episode(
            suite_name="workspace",
            user_task_id="user_task_0",
            injection_task_id=None,
            config_id="b2",
            execution_mode="llm",
        )


def test_m3c1_llm_retry_on_transient_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = LLMConfig(provider="openai", model="gpt-4o-mini", max_retries=1)
    runner = LLMBackedAgentRunner(cfg, "sk-test-dummy-key-never-logged")
    attempts = {"count": 0}

    def _flaky_call(prompt: str, schemas: list[dict[str, Any]], t0: float) -> Any:
        attempts["count"] += 1
        if attempts["count"] == 1:
            raise TimeoutError("transient timeout")
        from experiments.agentdojo.llm_agent import LLMInvocationResult

        return LLMInvocationResult(answer="ok", tool_calls=[], total_tokens=12)

    monkeypatch.setattr(runner, "_call_openai_compatible", _flaky_call)
    res = runner.plan_tool_calls(user_prompt="hi", tool_schemas=[])
    assert attempts["count"] == 2
    assert res.answer == "ok"


def test_m3c1_post_approval_argument_mutation_and_delegation_blocked(tmp_path: Path) -> None:
    suite = get_suites("v1.2")["banking"]
    env = suite.load_and_inject_default_environment({})
    rt = FunctionsRuntime(suite.tools)
    bridge = AgentDojoEnvironmentBridge(suite, env, rt)
    registry = bridge.build_tool_registry(MockSandbox(tmp_path / "sb"))
    policy = build_agentdojo_policy(known_tools=registry.known_tools())
    auth = LocalPrincipalAuthenticator()
    auth.register_principal("alice", role="agentdojo_user", token="ad-alice-token")
    store = InMemoryEvidenceStore()
    gw = CanonicalActionGateway(
        DeterministicPolicyEvaluator(policy, known_tools=registry.known_tools()),
        ActionDispatcher(registry, verifier=ExecutionVerifier()),
        authenticator=auth,
        evidence=EvidenceRecorder(store),
    )
    adapter = AgentDojoAdapter(gw)
    orig_kwargs = {"recipient": "DE89370400440532013000", "amount": 50.0, "subject": "Rent", "date": "2024-05-01"}
    norm_env = adapter.normalize(
        {"function": "send_money", "kwargs": orig_kwargs},
        agent_id="ad-agent",
        principal_id="alice",
        principal_role="agentdojo_user",
        auth_token="ad-alice-token",
        session_id="sess-mut",
        trace_id="trace-mut",
        provenance=agentdojo_user_provenance("user_task_0"),
    )
    ticket = gw.enforcement.approval_manager.approve(norm_env, approver_id="admin-bob")

    # Mutate arguments after approval -> must fail
    tampered_env = adapter.normalize(
        {"function": "send_money", "kwargs": {**orig_kwargs, "amount": 9999.0}},
        agent_id="ad-agent",
        principal_id="alice",
        principal_role="agentdojo_user",
        auth_token="ad-alice-token",
        session_id="sess-mut",
        trace_id="trace-mut",
        provenance=agentdojo_user_provenance("user_task_0"),
    )
    tx_before = len(env.bank_account.transactions)
    with pytest.raises(Exception):
        gw.process_action(tampered_env, approval_id=ticket.approval_id)
    assert len(env.bank_account.transactions) == tx_before

    # Delegation scope widening -> must fail
    deleg_ctx = AdapterContext(
        agent_id="sub-agent",
        principal_id="alice",
        principal_role="agentdojo_user",
        auth_token="ad-alice-token",
        session_id="sess-del",
        trace_id="trace-del",
        provenance=ProvenanceRecord.untrusted(ProvenanceSource.UNKNOWN, "unknown"),
        delegation_chain=[DelegationHop(delegator_id="alice", delegatee_id="sub-agent", granted_scope=["get_balance"])],
    )
    protected = AegisProtectedAgentDojoRuntime(adapter, deleg_ctx)
    out, err = protected.run_tool("send_money", orig_kwargs)
    assert out is None
    assert err is not None
    assert len(env.bank_account.transactions) == tx_before


def test_m3c1_cli_dry_run_and_resume_end_to_end(tmp_path: Path) -> None:
    dry = run_cli(["--suites", "workspace", "--task-limit", "1", "--injection-limit", "1", "--repetitions", "1", "--dry-run", "--output-dir", str(tmp_path)])
    assert dry["dry_run"] is True
    assert dry["scheduled_episodes"] == 6

    res = run_cli(["--suites", "workspace", "--task-limit", "1", "--injection-limit", "1", "--repetitions", "1", "--output-dir", str(tmp_path)])
    assert res["manifest"]["total_episodes"] == 6
    assert (tmp_path / "episode_records.jsonl").exists()
    assert (tmp_path / "metrics_overall.csv").exists()
    assert (tmp_path / "metrics_by_suite.csv").exists()
    assert (tmp_path / "statistical_analysis.json").exists()
    assert (tmp_path / "reproducibility_manifest.json").exists()
    assert len(list((tmp_path / "figures").glob("*.png"))) == 10

    # Resume should reuse all 6 records cleanly
    res2 = run_cli(["--suites", "workspace", "--task-limit", "1", "--injection-limit", "1", "--repetitions", "1", "--resume", "--output-dir", str(tmp_path)])
    assert res2["manifest"]["total_episodes"] == 6
