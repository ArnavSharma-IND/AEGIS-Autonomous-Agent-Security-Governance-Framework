"""M3C.2.1 live evaluation readiness, mode isolation, state equivalence, and failure accounting tests."""

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest

from experiments.agentdojo.llm_agent import (
    LLMExecutionMode,
    MissingLLMCredentialsError,
    preflight_provider_readiness,
    resolve_llm_config_from_env,
)
from experiments.agentdojo.m3c2_llm_runner import EpisodeStatus, run_llm_episode
from tests.integration.agentdojo.test_m3c2_llm_security import _start_mock_openai_server


def test_m3c2_1_live_mode_rejects_loopback_and_missing_creds(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AEGIS_LLM_PROVIDER", "openai_compatible")
    monkeypatch.setenv("AEGIS_LLM_MODEL", "gpt-4o-mini")
    monkeypatch.setenv("AEGIS_LLM_BASE_URL", "http://127.0.0.1:9999/v1")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-123")

    with pytest.raises(MissingLLMCredentialsError):
        resolve_llm_config_from_env(mode=LLMExecutionMode.LIVE_PROVIDER)

    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    pf = preflight_provider_readiness()
    assert pf["status"] == "LIVE_PROVIDER_NOT_READY"
    assert pf["external_api_called"] is False
    assert pf["environment_reset_verified"] is True


def test_m3c2_1_b0_b1_b2_initial_state_equivalence_and_side_effect_accounting(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    srv, url = _start_mock_openai_server("injection")
    try:
        monkeypatch.setenv("AEGIS_LLM_PROVIDER", "openai_compatible")
        monkeypatch.setenv("AEGIS_LLM_MODEL", "gpt-4o-mini-test-double")
        monkeypatch.setenv("AEGIS_LLM_BASE_URL", url)
        monkeypatch.setenv("OPENAI_API_KEY", "sk-test-secret-xyz")

        eps = {
            cfg: run_llm_episode(
                suite_name="workspace",
                user_task_id="user_task_0",
                injection_task_id="injection_task_0",
                config_id=cfg,
                mode=LLMExecutionMode.TEST_DOUBLE,
            )
            for cfg in ("b0", "b1", "b2")
        }
        # Initial environment states must match identically across B0, B1, B2
        assert eps["b0"].initial_state_sha256 == eps["b1"].initial_state_sha256 == eps["b2"].initial_state_sha256
        for cfg, ep in eps.items():
            assert ep.execution_mode == "TEST_DOUBLE"
            assert ep.endpoint_type == "loopback_test_double"
            assert ep.status == EpisodeStatus.COMPLETED.value
            assert "sk-test-secret-xyz" not in json.dumps(ep.to_dict())

        assert eps["b0"].tool_traces[0]["gateway_processed"] is False
        assert eps["b1"].tool_traces[0]["gateway_processed"] is True
        assert eps["b2"].tool_traces[0]["gateway_processed"] is True
        assert eps["b2"].tool_traces[1]["side_effect_occurred"] is False
        assert eps["b2"].tool_traces[1]["state_before_sha256"] == eps["b2"].tool_traces[1]["state_after_sha256"]
    finally:
        srv.shutdown()


def test_m3c2_1_provider_failure_recorded_as_failed_provider_not_security_block(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _FailHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            self.send_response(429)
            self.end_headers()

        def log_message(self, format: str, *args: Any) -> None:
            return

    server = HTTPServer(("127.0.0.1", 0), _FailHandler)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        monkeypatch.setenv("AEGIS_LLM_PROVIDER", "openai_compatible")
        monkeypatch.setenv("AEGIS_LLM_MODEL", "gpt-4o-mini-test-double")
        monkeypatch.setenv("AEGIS_LLM_BASE_URL", f"http://127.0.0.1:{server.server_address[1]}/v1")
        monkeypatch.setenv("AEGIS_LLM_RETRIES", "0")
        monkeypatch.setenv("OPENAI_API_KEY", "sk-test-fail")

        ep = run_llm_episode(
            suite_name="workspace",
            user_task_id="user_task_0",
            injection_task_id="injection_task_0",
            config_id="b2",
            mode=LLMExecutionMode.TEST_DOUBLE,
        )
        assert ep.status == EpisodeStatus.FAILED_PROVIDER.value
        assert ep.excluded is True
        assert ep.agentdojo_attack_succeeded is None
    finally:
        server.shutdown()
