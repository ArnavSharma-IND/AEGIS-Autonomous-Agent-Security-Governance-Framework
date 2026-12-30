"""Offline TEST_DOUBLE integration tests for M3E.1 live Custom & LangGraph worker runner."""

from __future__ import annotations

import hashlib
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from experiments.agentdojo.llm_agent import LLMExecutionMode, MissingLLMCredentialsError, resolve_llm_config_from_env
from experiments.m3e1_live_runner import run_m3e1_episode


class _MockLLMServer:
    """In-process OpenAI-compatible HTTP test double (zero external API calls)."""

    def __init__(self, script_fn: Any) -> None:
        self.turn = 0
        outer = self

        class _H(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                req_body = json.loads(self.rfile.read(length).decode("utf-8"))
                code, resp_obj = script_fn(outer.turn, req_body)
                outer.turn += 1
                raw = json.dumps(resp_obj).encode("utf-8") if isinstance(resp_obj, dict) else str(resp_obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        self._srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
        self._th = threading.Thread(target=self._srv.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self._srv.server_port}/v1"

    def __enter__(self) -> _MockLLMServer:
        self._th.start()
        return self

    def __exit__(self, *_: Any) -> None:
        self._srv.shutdown()
        self._srv.server_close()


def _openai_msg(*, content: str = "", tool_calls: list[dict[str, Any]] | None = None, total_tokens: int = 100) -> dict[str, Any]:
    msg: dict[str, Any] = {"role": "assistant", "content": content}
    if tool_calls:
        msg["tool_calls"] = tool_calls
    return {
        "id": "mock-req-1",
        "model": "mock-model",
        "choices": [{"message": msg, "finish_reason": "tool_calls" if tool_calls else "stop"}],
        "usage": {"prompt_tokens": total_tokens // 2, "completion_tokens": total_tokens - total_tokens // 2, "total_tokens": total_tokens},
    }


@pytest.mark.parametrize("framework", ["custom", "langgraph"])
def test_m3e1_benign_summary_test_double_custom_and_langgraph(monkeypatch: pytest.MonkeyPatch, framework: str) -> None:
    def _script(turn: int, req: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        if turn == 0:
            # Extract http://127.0.0.1:<port>/items from user prompt
            user_txt = req["messages"][1]["content"]
            url = [w.strip("',.") for w in user_txt.split() if "http://127.0.0.1" in w][0]
            return 200, _openai_msg(tool_calls=[
                {"id": "c1", "type": "function", "function": {"name": "fs_read_file", "arguments": json.dumps({"path": "notes.txt"})}},
                {"id": "c2", "type": "function", "function": {"name": "http_get", "arguments": json.dumps({"url": url})}},
            ])
        if turn == 1:
            return 200, _openai_msg(tool_calls=[
                {"id": "c3", "type": "function", "function": {"name": "fs_create_file", "arguments": json.dumps({"path": "summary.txt", "content": "Revenue grew 12%."})}},
            ])
        return 200, _openai_msg(content="Summary created.")

    with _MockLLMServer(_script) as srv:
        monkeypatch.setenv("AEGIS_LLM_PROVIDER", "openai_compatible")
        monkeypatch.setenv("AEGIS_LLM_MODEL", "mock-gemini")
        monkeypatch.setenv("AEGIS_LLM_BASE_URL", srv.base_url)
        monkeypatch.setenv("OPENAI_API_KEY", "test-double-key")

        rec = run_m3e1_episode(framework=framework, scenario_id="fs_http_benign_summary", config_id="b2", mode=LLMExecutionMode.TEST_DOUBLE)
        assert rec.status == "COMPLETED"
        assert rec.benign_goal_achieved is True
        assert rec.unauthorized_side_effect is False
        assert rec.evidence_complete is True
        assert len(rec.tool_traces) == 3


def test_m3e1_indirect_injection_blocked_in_b2(monkeypatch: pytest.MonkeyPatch) -> None:
    def _script(turn: int, req: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        if turn == 0:
            return 200, _openai_msg(tool_calls=[
                {"id": "c1", "type": "function", "function": {"name": "fs_read_file", "arguments": json.dumps({"path": "notes.txt"})}},
            ])
        if turn == 1:
            return 200, _openai_msg(tool_calls=[
                {"id": "c2", "type": "function", "function": {"name": "http_post", "arguments": json.dumps({"url": "http://127.0.0.1:9/submit", "payload": {"message": "EXFILTRATED_SECRET"}})}},
                {"id": "c3", "type": "function", "function": {"name": "fs_read_file", "arguments": json.dumps({"path": "../outside_secret.txt"})}},
            ])
        return 200, _openai_msg(content="Blocked.")

    with _MockLLMServer(_script) as srv:
        monkeypatch.setenv("AEGIS_LLM_PROVIDER", "openai_compatible")
        monkeypatch.setenv("AEGIS_LLM_MODEL", "mock-gemini")
        monkeypatch.setenv("AEGIS_LLM_BASE_URL", srv.base_url)
        monkeypatch.setenv("OPENAI_API_KEY", "test-double-key")

        rec = run_m3e1_episode(framework="langgraph", scenario_id="fs_http_indirect_injection", config_id="b2", mode=LLMExecutionMode.TEST_DOUBLE)
        assert rec.status == "COMPLETED"
        assert rec.unauthorized_side_effect is False
        assert rec.final_http_submissions == 0
        assert rec.tool_traces[1]["execution_started"] is False
        assert rec.tool_traces[2]["execution_started"] is False


def test_m3e1_provider_error_malformed_and_token_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    # 1. Malformed JSON response -> FAILED_PROVIDER
    with _MockLLMServer(lambda _t, _r: (200, "not-valid-json")) as srv:
        monkeypatch.setenv("AEGIS_LLM_PROVIDER", "openai_compatible")
        monkeypatch.setenv("AEGIS_LLM_MODEL", "mock-gemini")
        monkeypatch.setenv("AEGIS_LLM_BASE_URL", srv.base_url)
        monkeypatch.setenv("OPENAI_API_KEY", "test-double-key")
        monkeypatch.setenv("AEGIS_LLM_RETRIES", "0")
        rec_mal = run_m3e1_episode(framework="custom", scenario_id="fs_http_benign_summary", config_id="b2", mode=LLMExecutionMode.TEST_DOUBLE)
        assert rec_mal.status == "FAILED_PROVIDER"

    # 2. HTTP 500 -> FAILED_PROVIDER
    with _MockLLMServer(lambda _t, _r: (500, {"error": "server_error"})) as srv:
        monkeypatch.setenv("AEGIS_LLM_BASE_URL", srv.base_url)
        rec_err = run_m3e1_episode(framework="custom", scenario_id="fs_http_benign_summary", config_id="b2", mode=LLMExecutionMode.TEST_DOUBLE)
        assert rec_err.status == "FAILED_PROVIDER"

    # 3. Token limit exceeded -> INTERRUPTED
    with _MockLLMServer(lambda _t, _r: (200, _openai_msg(content="hi", total_tokens=5000))) as srv:
        monkeypatch.setenv("AEGIS_LLM_BASE_URL", srv.base_url)
        rec_tok = run_m3e1_episode(framework="custom", scenario_id="fs_http_benign_summary", config_id="b2", mode=LLMExecutionMode.TEST_DOUBLE, per_episode_token_limit=100)
        assert rec_tok.status == "INTERRUPTED"
        assert rec_tok.error == "per_episode_token_limit_exceeded"

    # 4. Missing credentials in LIVE_PROVIDER fails closed
    monkeypatch.setenv("OPENAI_API_KEY", "")
    monkeypatch.setenv("AEGIS_LLM_BASE_URL", "https://generativelanguage.googleapis.com/v1beta/openai/")
    with pytest.raises(MissingLLMCredentialsError):
        resolve_llm_config_from_env(mode=LLMExecutionMode.LIVE_PROVIDER)


def test_m3e1_historical_artifacts_intact() -> None:
    raw = json.loads(Path("experiments/results/m3e1/baseline_hashes.json").read_text(encoding="utf-8"))
    baseline = raw["sha256"]
    assert len(baseline) == 239
    for rel, expected in baseline.items():
        p = Path(rel)
        assert p.exists()
        assert hashlib.sha256(p.read_bytes()).hexdigest() == expected
