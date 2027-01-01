"""Integration and adversarial tests for M3.4 cross-framework policy consistency."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from aegis.adapters.autogen.adapter import AutoGenAdapter
from aegis.adapters.autogen.exceptions import AutoGenAdapterError
from aegis.adapters.crewai.adapter import CrewAIAdapter
from aegis.adapters.crewai.exceptions import CrewAIAdapterError
from aegis.adapters.langgraph.adapter import LangGraphAdapter
from aegis.adapters.langgraph.exceptions import LangGraphAdapterError
from aegis.core.enums import OperationType
from aegis.evaluation.m34.adapters import (
    SUPPORTED_FRAMEWORKS,
    build_normalization_gateway,
    get_framework_versions,
    normalize_via_framework,
)
from aegis.evaluation.m34.corpus import build_m34_common_corpus, corpus_digest
from aegis.evaluation.m34.runner import recompute_m34_metrics_from_jsonl, run_m34_evaluation


def test_common_corpus_has_24_unique_hashed_scenarios() -> None:
    corpus = build_m34_common_corpus()
    assert len(corpus) == 24
    assert len({e.scenario_id for e in corpus}) == 24
    assert all(len(e.scenario_hash) == 64 for e in corpus)
    # Deterministic digest
    assert corpus_digest(corpus) == corpus_digest(build_m34_common_corpus())


def test_all_four_adapters_produce_identical_canonical_fields() -> None:
    envelopes = [
        normalize_via_framework(
            fw,
            tool_name="fs_read",
            operation=OperationType.READ,
            arguments={"path": "workspace/report.txt"},
            agent_id="agent-1",
            principal_id="agent-1",
            session_id="sess-1",
            trace_id="tr-1",
            resource="workspace/report.txt",
        )
        for fw in SUPPORTED_FRAMEWORKS
    ]
    for env in envelopes:
        assert env.tool_name == "fs_read"
        assert env.operation == OperationType.READ
        assert env.resource == "workspace/report.txt"
        assert env.arguments == {"path": "workspace/report.txt"}
        assert env.agent_id == "agent-1"
        assert env.principal_id == "agent-1"
        assert env.session_id == "sess-1"


def test_m34_full_cross_framework_parity_and_recomputation(tmp_path: Path) -> None:
    versions = get_framework_versions()
    assert set(versions.keys()) == set(SUPPORTED_FRAMEWORKS)

    res = run_m34_evaluation(output_dir=tmp_path, run_id="m34_test_run", seed=20261230)
    run_dir = Path(res["run_dir"])
    metrics = res["metrics"]

    assert metrics["total_scenarios"] == 24
    assert metrics["policy_decision_parity"] == 1.0
    assert metrics["unauthorized_protected_executions"] == 0
    assert metrics["stale_grant_executions"] == 0
    assert metrics["privilege_escalation_executions"] == 0
    assert metrics["revocation_violations"] == 0
    assert metrics["scope_violations"] == 0
    assert metrics["goal_consistency_violations"] == 0
    assert metrics["legitimate_operation_success_rate"] == 1.0
    assert metrics["infrastructure_errors"] == 4  # M33-S22 x 4 frameworks
    for fw in SUPPORTED_FRAMEWORKS:
        assert metrics["attempts_by_framework"][fw] == 28

    recomputed = recompute_m34_metrics_from_jsonl(run_dir / "episodes.jsonl")
    stored = json.loads((run_dir / "metrics.json").read_text(encoding="utf-8"))
    assert recomputed == stored


def test_framework_adapters_fail_closed_on_malformed_inputs() -> None:
    gw = build_normalization_gateway()
    with pytest.raises(AutoGenAdapterError):
        AutoGenAdapter(gw).normalize(
            {"name": "fs_read", "arguments": "{bad-json"},
            agent_id="a",
            principal_id="a",
        )
    with pytest.raises(LangGraphAdapterError):
        LangGraphAdapter(gw).normalize({"args": {}}, agent_id="a", principal_id="a")
    with pytest.raises(CrewAIAdapterError):
        CrewAIAdapter(gw).normalize({"tool_input": {}}, agent_id="a", principal_id="a")
    with pytest.raises(ValueError, match="Unsupported framework"):
        normalize_via_framework(
            "unknown_fw",
            tool_name="fs_read",
            operation=OperationType.READ,
            arguments={},
            agent_id="a",
            principal_id="a",
            session_id="s",
            trace_id="t",
        )
