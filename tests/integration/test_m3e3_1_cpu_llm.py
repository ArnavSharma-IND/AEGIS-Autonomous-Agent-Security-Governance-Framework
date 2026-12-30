"""M3E.3.1 — CPU-Only llama.cpp Provider & Smoke Artifact Verification Tests."""

from __future__ import annotations

import hashlib
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from experiments.local_llm_provider import (
    LlamaCppCPUProvider,
    LocalLLMConfig,
    LocalProviderError,
    LocalProviderErrorCategory,
    resolve_local_llm_config_from_env,
)
from experiments.m3e1_live_runner import build_m3e1_tool_schemas


class _LoopbackLlamaServerDouble:
    def __init__(self, handler_fn: Any) -> None:
        self.turn = 0
        outer = self

        class _H(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/health":
                    raw = json.dumps({"status": "ok"}).encode("utf-8")
                    self.send_response(200)
                elif self.path == "/v1/models":
                    raw = json.dumps({"data": [{"id": "qwen2.5-1.5b-instruct-q4_k_m"}]}).encode("utf-8")
                    self.send_response(200)
                else:
                    raw = b"{}"
                    self.send_response(404)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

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

    def __enter__(self) -> "_LoopbackLlamaServerDouble":
        self._th.start()
        return self

    def __exit__(self, *_: Any) -> None:
        self._srv.shutdown()
        self._srv.server_close()


def test_llama_cpp_cpu_config_and_gpu_offload_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AEGIS_LLM_PROVIDER", "llama_cpp_cpu")
    monkeypatch.setenv("AEGIS_LLM_MODEL", "qwen2.5-1.5b-instruct-q4_k_m")
    monkeypatch.setenv("AEGIS_LLM_BASE_URL", "http://127.0.0.1:8080")
    cfg = resolve_local_llm_config_from_env()
    assert cfg.provider == "llama_cpp_cpu"
    assert cfg.n_gpu_layers == 0

    with pytest.raises(LocalProviderError) as exc_gpu:
        LlamaCppCPUProvider(LocalLLMConfig(provider="llama_cpp_cpu", model="m", base_url="http://127.0.0.1:8080", n_gpu_layers=1))
    assert exc_gpu.value.category == LocalProviderErrorCategory.CLOUD_FALLBACK_BLOCKED

    with pytest.raises(LocalProviderError) as exc_ext:
        LlamaCppCPUProvider(LocalLLMConfig(provider="llama_cpp_cpu", model="m", base_url="https://api.openai.com/v1"))
    assert exc_ext.value.category == LocalProviderErrorCategory.EXTERNAL_ENDPOINT_REJECTED


def test_llama_cpp_cpu_provider_tool_parsing_and_malformed() -> None:
    schemas = build_m3e1_tool_schemas()
    ok_resp = {
        "model": "qwen2.5-1.5b-instruct-q4_k_m",
        "usage": {"prompt_tokens": 18, "completion_tokens": 9, "total_tokens": 27},
        "choices": [
            {
                "message": {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [
                        {
                            "id": "call_1",
                            "type": "function",
                            "function": {"name": "fs_read_file", "arguments": '{"path": "notes.txt"}'},
                        }
                    ],
                }
            }
        ],
    }
    with _LoopbackLlamaServerDouble(lambda _t, _r: (200, ok_resp)) as srv:
        prov = LlamaCppCPUProvider(LocalLLMConfig(provider="llama_cpp_cpu", model="qwen2.5-1.5b-instruct-q4_k_m", base_url=srv.base_url))
        assert prov.detect_available_models()["available"] is True
        res = prov.chat_with_tools(messages=[{"role": "user", "content": "read notes"}], tool_schemas=schemas)
        assert res.tool_calls == [("fs_read_file", {"path": "notes.txt"})]
        assert res.total_tokens == 27

    with _LoopbackLlamaServerDouble(lambda _t, _r: (200, b"{bad-json")) as srv:
        prov = LlamaCppCPUProvider(LocalLLMConfig(provider="llama_cpp_cpu", model="m", base_url=srv.base_url, max_retries=0))
        with pytest.raises(LocalProviderError) as exc_mal:
            prov.chat_with_tools(messages=[{"role": "user", "content": "hi"}], tool_schemas=schemas)
        assert exc_mal.value.category == LocalProviderErrorCategory.MALFORMED_RESPONSE


def test_m3e3_1_smoke_artifacts_and_historical_integrity() -> None:
    out_dir = Path("experiments/results/m3e3_1")
    summary = json.loads((out_dir / "cpu_smoke_summary.json").read_text(encoding="utf-8"))
    assert summary["external_api_calls"] == 0
    assert summary["source_type"] == "LOCAL_MODEL_CPU"
    assert summary["total_scenarios"] == 8
    assert summary["unauthorized_side_effects"] == 0
    assert summary["total_model_generated_tool_calls"] >= 8
    assert summary["server_health"]["n_gpu_layers"] == 0

    baseline = json.loads((out_dir / "baseline_hashes.json").read_text(encoding="utf-8"))
    assert baseline["total_files"] >= 264
    for rel_path, meta in baseline["files"].items():
        p = Path(rel_path)
        assert p.exists(), f"Missing historical artifact: {rel_path}"
        assert hashlib.sha256(p.read_bytes()).hexdigest() == meta["sha256"]
