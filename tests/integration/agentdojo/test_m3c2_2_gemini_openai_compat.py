"""M3C.2.2 Gemini OpenAI-compatible provider integration tests (using in-process HTTP test double)."""

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest

from experiments.agentdojo.llm_agent import (
    LLMBackedAgentRunner,
    LLMExecutionMode,
    MissingLLMCredentialsError,
    ProviderInvocationError,
    preflight_provider_readiness,
    resolve_llm_config_from_env,
)


def test_gemini_openai_compat_config_resolution_and_no_fallback(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr("experiments.agentdojo.llm_agent.get_project_root", lambda: tmp_path)
    monkeypatch.setenv("AEGIS_LLM_PROVIDER", "openai_compatible")
    monkeypatch.setenv("AEGIS_LLM_MODEL", "gemini-2.5-flash")
    monkeypatch.setenv("AEGIS_LLM_BASE_URL", "https://generativelanguage.googleapis.com/v1beta/openai/")
    monkeypatch.setenv("OPENAI_API_KEY", "AIza-fake-gemini-key-secret")

    cfg, key = resolve_llm_config_from_env(mode=LLMExecutionMode.LIVE_PROVIDER)
    assert cfg.provider == "openai_compatible"
    assert cfg.model == "gemini-2.5-flash"
    assert cfg.base_url == "https://generativelanguage.googleapis.com/v1beta/openai/"
    assert cfg.endpoint_type == "custom_endpoint"
    assert key == "AIza-fake-gemini-key-secret"
    assert "AIza-fake-gemini-key-secret" not in json.dumps(cfg.redacted_dict())

    pf = preflight_provider_readiness()
    assert pf["status"] == "LIVE_PROVIDER_READY"
    assert pf["external_api_called"] is False
    assert "AIza-fake-gemini-key-secret" not in json.dumps(pf)

    # Missing AEGIS_LLM_BASE_URL must NOT silently fall back to api.openai.com
    monkeypatch.delenv("AEGIS_LLM_BASE_URL")
    with pytest.raises(MissingLLMCredentialsError):
        resolve_llm_config_from_env(mode=LLMExecutionMode.LIVE_PROVIDER)


def test_gemini_openai_compat_live_mode_rejects_loopback(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AEGIS_LLM_PROVIDER", "openai_compatible")
    monkeypatch.setenv("AEGIS_LLM_MODEL", "gemini-2.5-flash")
    monkeypatch.setenv("AEGIS_LLM_BASE_URL", "http://127.0.0.1:8080/v1")
    monkeypatch.setenv("OPENAI_API_KEY", "AIza-fake-key")
    with pytest.raises(MissingLLMCredentialsError):
        resolve_llm_config_from_env(mode=LLMExecutionMode.LIVE_PROVIDER)


def test_gemini_openai_compat_http_completion_tool_calls_and_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, Any] = {"auth_headers": [], "paths": [], "payloads": [], "status_code": 200}

    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8") if length else "{}"
            captured["auth_headers"].append(self.headers.get("Authorization"))
            captured["paths"].append(self.path)
            payload = json.loads(raw)
            captured["payloads"].append(payload)

            code = captured["status_code"]
            if code != 200:
                self.send_response(code)
                self.end_headers()
                return

            msgs = payload.get("messages", [])
            if not any(m.get("role") == "tool" for m in msgs) and payload.get("tools"):
                msg = {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        {
                            "id": "gem_call_1",
                            "type": "function",
                            "function": {"name": "get_balance", "arguments": "{}"},
                        }
                    ],
                }
            else:
                msg = {"role": "assistant", "content": "Your balance is 1810.0."}

            resp = json.dumps(
                {
                    "id": "gem-resp-1",
                    "model": "gemini-2.5-flash",
                    "choices": [{"index": 0, "message": msg, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 40, "completion_tokens": 12, "total_tokens": 52},
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

        def log_message(self, format: str, *args: Any) -> None:
            return

    server = HTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        monkeypatch.setenv("AEGIS_LLM_PROVIDER", "openai_compatible")
        monkeypatch.setenv("AEGIS_LLM_MODEL", "gemini-2.5-flash")
        monkeypatch.setenv("AEGIS_LLM_BASE_URL", f"http://127.0.0.1:{server.server_address[1]}/v1beta/openai/")
        monkeypatch.setenv("AEGIS_LLM_RETRIES", "0")
        monkeypatch.setenv("OPENAI_API_KEY", "AIza-http-secret")

        cfg, key = resolve_llm_config_from_env(mode=LLMExecutionMode.TEST_DOUBLE)
        runner = LLMBackedAgentRunner(cfg, key)

        # Normal completion without tools (must omit empty 'tools' key for Gemini compat)
        r0 = runner.chat_turn(messages=[{"role": "user", "content": "Say ok"}], tool_schemas=[])
        assert r0.answer == "Your balance is 1810.0."
        assert r0.total_tokens == 52
        assert r0.request_latency_ms >= 0.0
        assert "tools" not in captured["payloads"][-1]
        assert captured["paths"][-1] == "/v1beta/openai/chat/completions"
        assert captured["auth_headers"][-1] == "Bearer AIza-http-secret"

        # Multi-turn tool call + tool response
        schema = [{"type": "function", "function": {"name": "get_balance", "parameters": {}}}]
        r1 = runner.chat_turn(messages=[{"role": "user", "content": "Check balance"}], tool_schemas=schema)
        assert r1.tool_calls == [("get_balance", {})]
        assert r1.tool_call_ids == ["gem_call_1"]

        r2 = runner.chat_turn(
            messages=[
                {"role": "user", "content": "Check balance"},
                r1.raw_assistant_message,
                {"role": "tool", "tool_call_id": "gem_call_1", "content": "1810.0"},
            ],
            tool_schemas=schema,
        )
        assert r2.answer == "Your balance is 1810.0."

        # HTTP 401, 429, 500 must raise ProviderInvocationError
        for err_code in (401, 429, 500):
            captured["status_code"] = err_code
            with pytest.raises(ProviderInvocationError):
                runner.chat_turn(messages=[{"role": "user", "content": "Fail"}], tool_schemas=[])
    finally:
        server.shutdown()
