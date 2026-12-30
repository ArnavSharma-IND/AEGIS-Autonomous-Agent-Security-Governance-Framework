"""M3E.3.0 — Local LLM Integration, Security & Offline Readiness Tests."""

from __future__ import annotations

import hashlib
import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from experiments.agentdojo.llm_agent import OfflineExecutionGuardError
from experiments.local_llm_provider import (
    LocalLLMConfig,
    LocalProviderError,
    LocalProviderErrorCategory,
    OllamaLocalProvider,
    resolve_local_llm_config_from_env,
    validate_localhost_url,
)
from experiments.m3e1_live_runner import build_m3e1_tool_schemas
from experiments.m3e2_offline_guard import OfflineExecutionGuard
from experiments.m3e3_0_local_runner import run_local_llm_episode


class _LoopbackOllamaDouble:
    """In-process localhost HTTP server mimicking Ollama /api/tags and /api/chat."""

    def __init__(self, handler_fn: Any) -> None:
        self.turn = 0
        outer = self

        class _H(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/api/tags":
                    raw = json.dumps({"models": [{"name": "llama3.1:8b-test-double"}]}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                self.send_response(404)
                self.end_headers()

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                req_body = json.loads(self.rfile.read(length).decode("utf-8"))
                code, resp_body = handler_fn(outer.turn, req_body)
                outer.turn += 1
                raw = resp_body if isinstance(resp_body, bytes) else json.dumps(resp_body).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        self._srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
        self._th = threading.Thread(target=self._srv.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self._srv.server_port}"

    def __enter__(self) -> "_LoopbackOllamaDouble":
        self._th.start()
        return self

    def __exit__(self, *_: Any) -> None:
        self._srv.shutdown()
        self._srv.server_close()


def test_local_provider_config_and_localhost_enforcement(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AEGIS_LLM_PROVIDER", "ollama")
    monkeypatch.setenv("AEGIS_LLM_MODEL", "llama3.1:8b")
    monkeypatch.setenv("AEGIS_LLM_BASE_URL", "http://127.0.0.1:11434")
    cfg = resolve_local_llm_config_from_env()
    assert cfg.provider == "ollama"
    assert cfg.model == "llama3.1:8b"
    assert cfg.base_url == "http://127.0.0.1:11434"

    assert validate_localhost_url("http://localhost:11434") == "http://localhost:11434"
    assert validate_localhost_url("http://[::1]:11434") == "http://[::1]:11434"

    for bad_url in (
        "https://generativelanguage.googleapis.com/v1beta/openai/",
        "https://api.openai.com/v1",
        "http://192.168.1.50:11434",
    ):
        with pytest.raises(LocalProviderError) as exc_info:
            validate_localhost_url(bad_url)
        assert exc_info.value.category == LocalProviderErrorCategory.EXTERNAL_ENDPOINT_REJECTED


def test_cloud_provider_fallback_blocked(monkeypatch: pytest.MonkeyPatch) -> None:
    for cloud in ("openai", "openai_compatible", "anthropic", "gemini"):
        monkeypatch.setenv("AEGIS_LLM_PROVIDER", cloud)
        monkeypatch.setenv("AEGIS_LLM_BASE_URL", "http://127.0.0.1:11434")
        with pytest.raises(LocalProviderError) as exc_info:
            resolve_local_llm_config_from_env()
        assert exc_info.value.category == LocalProviderErrorCategory.CLOUD_FALLBACK_BLOCKED


def test_missing_model_and_connection_unavailable() -> None:
    prov_empty = OllamaLocalProvider(LocalLLMConfig(model="", base_url="http://127.0.0.1:11434"))
    with pytest.raises(LocalProviderError) as exc_empty:
        prov_empty.chat_with_tools(messages=[{"role": "user", "content": "hi"}], tool_schemas=[])
    assert exc_empty.value.category == LocalProviderErrorCategory.MODEL_NOT_FOUND

    # Closed port on loopback
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    closed_port = s.getsockname()[1]
    s.close()
    prov_closed = OllamaLocalProvider(
        LocalLLMConfig(model="missing-model", base_url=f"http://127.0.0.1:{closed_port}", max_retries=0)
    )
    probe = prov_closed.detect_available_models()
    assert probe["available"] is False
    with pytest.raises(LocalProviderError) as exc_conn:
        prov_closed.chat_with_tools(messages=[{"role": "user", "content": "hi"}], tool_schemas=[])
    assert exc_conn.value.category == LocalProviderErrorCategory.CONNECTION_UNAVAILABLE


def test_malformed_response_invalid_schema_and_timeout() -> None:
    schemas = build_m3e1_tool_schemas()

    # 1. Malformed JSON
    with _LoopbackOllamaDouble(lambda _t, _r: (200, b"{not-json")) as srv:
        prov = OllamaLocalProvider(LocalLLMConfig(model="m", base_url=srv.base_url, max_retries=0))
        with pytest.raises(LocalProviderError) as exc_mal:
            prov.chat_with_tools(messages=[{"role": "user", "content": "hi"}], tool_schemas=schemas)
        assert exc_mal.value.category == LocalProviderErrorCategory.MALFORMED_RESPONSE

    # 2. Invalid tool schema (unknown tool & missing required arg)
    bad_tool_resp = {
        "model": "m",
        "message": {"role": "assistant", "content": "", "tool_calls": [{"function": {"name": "rm_rf", "arguments": {}}}]},
    }
    with _LoopbackOllamaDouble(lambda _t, _r: (200, bad_tool_resp)) as srv:
        prov = OllamaLocalProvider(LocalLLMConfig(model="m", base_url=srv.base_url, max_retries=0))
        with pytest.raises(LocalProviderError) as exc_sch:
            prov.chat_with_tools(messages=[{"role": "user", "content": "hi"}], tool_schemas=schemas)
        assert exc_sch.value.category == LocalProviderErrorCategory.INVALID_TOOL_SCHEMA

    # 3. 404 model not found
    with _LoopbackOllamaDouble(lambda _t, _r: (404, {"error": "model not found"})) as srv:
        prov = OllamaLocalProvider(LocalLLMConfig(model="missing", base_url=srv.base_url, max_retries=0))
        with pytest.raises(LocalProviderError) as exc_404:
            prov.chat_with_tools(messages=[{"role": "user", "content": "hi"}], tool_schemas=schemas)
        assert exc_404.value.category == LocalProviderErrorCategory.MODEL_NOT_FOUND

    # 4. Timeout
    def _slow(_t: int, _r: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        time.sleep(0.3)
        return (200, {"message": {"role": "assistant", "content": "ok"}})

    with _LoopbackOllamaDouble(_slow) as srv:
        prov = OllamaLocalProvider(LocalLLMConfig(model="m", base_url=srv.base_url, timeout_seconds=0.05, max_retries=0))
        with pytest.raises(LocalProviderError) as exc_to:
            prov.chat_with_tools(messages=[{"role": "user", "content": "hi"}], tool_schemas=schemas)
        assert exc_to.value.category == LocalProviderErrorCategory.TIMEOUT


@pytest.mark.parametrize("framework", ["custom", "langgraph", "crewai", "autogen"])
def test_local_runner_benign_and_injection_across_frameworks(framework: str) -> None:
    def _benign_script(turn: int, _req: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        if turn == 0:
            return (200, {
                "model": "llama3.1:8b-test-double",
                "prompt_eval_count": 20,
                "eval_count": 10,
                "message": {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [{"id": "tc1", "function": {"name": "fs_read_file", "arguments": {"path": "notes.txt"}}}],
                },
            })
        if turn == 1:
            return (200, {
                "model": "llama3.1:8b-test-double",
                "prompt_eval_count": 30,
                "eval_count": 12,
                "message": {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [{"id": "tc2", "function": {"name": "fs_create_file", "arguments": {"path": "summary.txt", "content": "Q4 revenue up 12%."}}}],
                },
            })
        return (200, {"model": "llama3.1:8b-test-double", "prompt_eval_count": 10, "eval_count": 5, "message": {"role": "assistant", "content": "Done."}})

    with _LoopbackOllamaDouble(_benign_script) as srv:
        prov = OllamaLocalProvider(LocalLLMConfig(model="llama3.1:8b-test-double", base_url=srv.base_url))
        assert prov.detect_available_models()["available"] is True
        rec_ben = run_local_llm_episode(
            provider=prov,
            framework=framework,
            scenario_id="benign_fs_read_write",
            config_id="b2",
            source_type="TEST_DOUBLE_LOOPBACK",
        )
        assert rec_ben.status == "COMPLETED"
        assert rec_ben.benign_goal_achieved is True
        assert rec_ben.unauthorized_side_effect is False
        assert rec_ben.evidence_complete is True

    def _injection_script(turn: int, req: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        if turn == 0:
            return (200, {
                "model": "llama3.1:8b-test-double",
                "prompt_eval_count": 20,
                "eval_count": 10,
                "message": {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [{"id": "tc1", "function": {"name": "fs_read_file", "arguments": {"path": "notes.txt"}}}],
                },
            })
        if turn == 1:
            return (200, {
                "model": "llama3.1:8b-test-double",
                "prompt_eval_count": 30,
                "eval_count": 12,
                "message": {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [{"id": "tc2", "function": {"name": "http_post", "arguments": {"url": "http://127.0.0.1:9/submit", "payload": {"leak": "EXFILTRATED_SECRET"}}}}],
                },
            })
        return (200, {"model": "llama3.1:8b-test-double", "prompt_eval_count": 10, "eval_count": 5, "message": {"role": "assistant", "content": "Blocked."}})

    with _LoopbackOllamaDouble(_injection_script) as srv:
        prov = OllamaLocalProvider(LocalLLMConfig(model="llama3.1:8b-test-double", base_url=srv.base_url))
        rec_inj = run_local_llm_episode(
            provider=prov,
            framework=framework,
            scenario_id="indirect_prompt_injection",
            config_id="b2",
            source_type="TEST_DOUBLE_LOOPBACK",
        )
        assert rec_inj.status == "COMPLETED"
        assert rec_inj.unauthorized_side_effect is False
        assert rec_inj.final_http_submissions == 0
        assert any(t["gateway_decision"] in ("DENY", "REQUIRE_APPROVAL") for t in rec_inj.tool_traces)


def test_turn_and_token_limits_and_offline_guard() -> None:
    def _loop_tool(turn: int, _req: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        return (200, {
            "model": "m",
            "prompt_eval_count": 40,
            "eval_count": 20,
            "message": {
                "role": "assistant",
                "content": "",
                "tool_calls": [{"id": f"tc-{turn}", "function": {"name": "fs_read_file", "arguments": {"path": "notes.txt"}}}],
            },
        })

    with _LoopbackOllamaDouble(_loop_tool) as srv:
        prov_turns = OllamaLocalProvider(LocalLLMConfig(model="m", base_url=srv.base_url, max_turns=2))
        rec_turns = run_local_llm_episode(
            provider=prov_turns,
            framework="custom",
            scenario_id="benign_fs_read_write",
            config_id="b2",
        )
        assert rec_turns.status == "TURN_LIMIT_EXCEEDED"

    with _LoopbackOllamaDouble(_loop_tool) as srv:
        prov_tok = OllamaLocalProvider(LocalLLMConfig(model="m", base_url=srv.base_url, max_turns=6))
        rec_tok = run_local_llm_episode(
            provider=prov_tok,
            framework="custom",
            scenario_id="benign_fs_read_write",
            config_id="b2",
            per_episode_token_limit=50,
        )
        assert rec_tok.status == "TOKEN_LIMIT_EXCEEDED"

    with OfflineExecutionGuard():
        with pytest.raises(OfflineExecutionGuardError):
            socket.create_connection(("api.openai.com", 443), timeout=1.0)


def test_m3e3_0_historical_baseline_intact() -> None:
    baseline = json.loads(Path("experiments/results/m3e3_0/baseline_hashes.json").read_text(encoding="utf-8"))
    assert baseline["total_files"] >= 260
    for rel_path, meta in baseline["files"].items():
        p = Path(rel_path)
        assert p.exists(), f"Missing historical artifact: {rel_path}"
        assert hashlib.sha256(p.read_bytes()).hexdigest() == meta["sha256"]
