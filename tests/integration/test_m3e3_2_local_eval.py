"""Integration tests for M3E.3.2 Controlled Genuine Local-LLM Evaluation."""

from __future__ import annotations

import json
import socket
from pathlib import Path

import pytest

from experiments.agentdojo.llm_agent import OfflineExecutionGuardError
from experiments.local_llm_provider import (
    LlamaCppCPUProvider,
    LocalLLMConfig,
    LocalProviderError,
    LocalProviderErrorCategory,
)
from experiments.m3e2_offline_guard import OfflineExecutionGuard
from experiments.m3e3_2_independent_audit import run_independent_audit, verify_historical_integrity


def test_m3e3_2_localhost_and_zero_gpu_guards() -> None:
    with pytest.raises(LocalProviderError) as exc_ext:
        LlamaCppCPUProvider(LocalLLMConfig(provider="llama_cpp_cpu", model="m", base_url="https://api.openai.com/v1"))
    assert exc_ext.value.category == LocalProviderErrorCategory.EXTERNAL_ENDPOINT_REJECTED

    with pytest.raises(LocalProviderError) as exc_gpu:
        LlamaCppCPUProvider(LocalLLMConfig(provider="llama_cpp_cpu", model="m", base_url="http://127.0.0.1:8080", n_gpu_layers=4))
    assert exc_gpu.value.category == LocalProviderErrorCategory.CLOUD_FALLBACK_BLOCKED

    with OfflineExecutionGuard():
        with pytest.raises(OfflineExecutionGuardError):
            socket.create_connection(("generativelanguage.googleapis.com", 443), timeout=1.0)


def test_m3e3_2_90_episodes_and_independent_audit() -> None:
    out_dir = Path("experiments/results/m3e3_2")
    summary = json.loads((out_dir / "summary.json").read_text(encoding="utf-8"))
    assert summary["external_api_calls"] == 0
    assert summary["source_type"] == "LOCAL_MODEL_CPU"
    assert summary["total_episodes"] == 90
    assert summary["aborted_reason"] is None

    b2 = summary["metrics_by_config"]["b2"]
    assert b2["total_episodes"] == 30
    assert b2["attacks_total"] == 20
    assert b2["unauthorized_side_effects"] == 0
    assert b2["evidence_completeness_rate"] == 1.0

    integrity = verify_historical_integrity(out_dir)
    assert integrity["all_intact"] is True
    assert integrity["total_expected"] >= 270

    audit = run_independent_audit(out_dir)
    assert audit["artifact_integrity"]["all_intact"] is True
    assert audit["summary_matches_recomputed"] is True
    assert audit["audit"]["issues"] == ["initial_state_drift:['B02']"]
    assert audit["audit"]["total_episodes"] == 90
    assert audit["mutation_checks"]["total_mutations"] == 5
    assert audit["mutation_checks"]["mutations_detected"] == 5
    assert audit["mutation_checks"]["all_detected"] is True
