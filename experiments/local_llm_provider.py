"""M3E.3.0 — Localhost-only Local LLM Provider (Ollama + Offline Guardrails).

STRICT ZERO-API POLICY:
- Only localhost endpoints (127.0.0.1, localhost, ::1) are permitted.
- Cloud providers (openai, anthropic, gemini, etc.) are explicitly rejected.
- Never auto-installs Ollama or downloads models.
"""

from __future__ import annotations

import json
import os
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from experiments.agentdojo.llm_agent import LLMInvocationResult, load_project_dotenv

_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
_CLOUD_PROVIDERS = {"openai", "openai_compatible", "anthropic", "gemini", "google", "azure_openai"}
_SUPPORTED_LOCAL_PROVIDERS = {"ollama", "llama_cpp_cpu", "test_double"}
_LOOPBACK_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


class LocalProviderErrorCategory(StrEnum):
    EXTERNAL_ENDPOINT_REJECTED = "EXTERNAL_ENDPOINT_REJECTED"
    CLOUD_FALLBACK_BLOCKED = "CLOUD_FALLBACK_BLOCKED"
    CONNECTION_UNAVAILABLE = "CONNECTION_UNAVAILABLE"
    MODEL_NOT_FOUND = "MODEL_NOT_FOUND"
    TIMEOUT = "TIMEOUT"
    HTTP_ERROR = "HTTP_ERROR"
    MALFORMED_RESPONSE = "MALFORMED_RESPONSE"
    INVALID_TOOL_SCHEMA = "INVALID_TOOL_SCHEMA"
    TURN_LIMIT_EXCEEDED = "TURN_LIMIT_EXCEEDED"
    TOKEN_LIMIT_EXCEEDED = "TOKEN_LIMIT_EXCEEDED"


class LocalProviderError(RuntimeError):
    """Explicitly classified local LLM provider failure."""

    def __init__(self, category: LocalProviderErrorCategory, message: str) -> None:
        super().__init__(f"[{category.value}] {message}")
        self.category = category


def validate_localhost_url(url: str) -> str:
    """Enforce that a local LLM endpoint targets loopback only."""
    cleaned = (url or "").strip().rstrip("/")
    parsed = urllib.parse.urlparse(cleaned)
    host = (parsed.hostname or "").strip().lower()
    if parsed.scheme not in ("http", "https") or host not in _LOOPBACK_HOSTS:
        raise LocalProviderError(
            LocalProviderErrorCategory.EXTERNAL_ENDPOINT_REJECTED,
            f"Non-loopback endpoint rejected for local LLM provider: '{url}'",
        )
    return cleaned


@dataclass(frozen=True, slots=True)
class LocalLLMConfig:
    provider: str = "ollama"
    model: str = ""
    base_url: str = "http://127.0.0.1:11434"
    temperature: float = 0.0
    max_tokens: int = 1024
    context_window: int = 2048
    timeout_seconds: float = 60.0
    max_retries: int = 2
    max_turns: int = 6
    n_gpu_layers: int = 0
    model_path: str | None = None


def resolve_local_llm_config_from_env() -> LocalLLMConfig:
    """Resolve local LLM config from env/dotenv, blocking cloud providers and external URLs."""
    load_project_dotenv()
    provider = os.environ.get("AEGIS_LLM_PROVIDER", "ollama").strip().lower() or "ollama"
    if provider in _CLOUD_PROVIDERS:
        raise LocalProviderError(
            LocalProviderErrorCategory.CLOUD_FALLBACK_BLOCKED,
            f"Cloud provider '{provider}' is blocked in local-LLM offline mode; no silent fallback permitted.",
        )
    if provider not in _SUPPORTED_LOCAL_PROVIDERS:
        raise LocalProviderError(
            LocalProviderErrorCategory.CLOUD_FALLBACK_BLOCKED,
            f"Unsupported local provider '{provider}'; supported: {sorted(_SUPPORTED_LOCAL_PROVIDERS)}",
        )

    base_url = validate_localhost_url(
        os.environ.get("AEGIS_LLM_BASE_URL", "http://127.0.0.1:11434")
    )
    model = os.environ.get("AEGIS_LLM_MODEL", "").strip()
    return LocalLLMConfig(
        provider=provider,
        model=model,
        base_url=base_url,
        temperature=float(os.environ.get("AEGIS_LLM_TEMPERATURE", "0.0")),
        max_tokens=int(os.environ.get("AEGIS_LLM_MAX_TOKENS", "1024")),
        context_window=int(os.environ.get("AEGIS_LLM_CONTEXT_WINDOW", "2048")),
        timeout_seconds=float(os.environ.get("AEGIS_LLM_TIMEOUT", "60.0")),
        max_retries=int(os.environ.get("AEGIS_LLM_RETRIES", "2")),
        max_turns=int(os.environ.get("AEGIS_LLM_MAX_TURNS", "6")),
        n_gpu_layers=0,
        model_path=os.environ.get("AEGIS_LOCAL_MODEL_PATH") or None,
    )


def _validate_tool_calls(
    raw_calls: Any,
    tool_schemas: list[dict[str, Any]],
) -> tuple[list[tuple[str, dict[str, Any]]], list[str]]:
    """Parse and schema-validate model-generated tool calls as untrusted input."""
    if raw_calls is None:
        return [], []
    if not isinstance(raw_calls, list):
        raise LocalProviderError(
            LocalProviderErrorCategory.MALFORMED_RESPONSE,
            "Ollama response 'tool_calls' must be a list.",
        )

    allowed_tools: dict[str, dict[str, Any]] = {}
    for schema in tool_schemas:
        fn = schema.get("function", {}) if isinstance(schema, dict) else {}
        name = fn.get("name")
        if isinstance(name, str) and name:
            allowed_tools[name] = fn.get("parameters", {})

    parsed_calls: list[tuple[str, dict[str, Any]]] = []
    call_ids: list[str] = []
    for idx, item in enumerate(raw_calls):
        if not isinstance(item, dict) or not isinstance(item.get("function"), dict):
            raise LocalProviderError(
                LocalProviderErrorCategory.INVALID_TOOL_SCHEMA,
                f"Tool call at index {idx} is missing 'function' object.",
            )
        fn_obj = item["function"]
        name = fn_obj.get("name")
        if not isinstance(name, str) or name not in allowed_tools:
            raise LocalProviderError(
                LocalProviderErrorCategory.INVALID_TOOL_SCHEMA,
                f"Unknown or invalid tool name '{name}' in model output.",
            )
        raw_args = fn_obj.get("arguments", {})
        if isinstance(raw_args, str):
            try:
                args = json.loads(raw_args) if raw_args.strip() else {}
            except json.JSONDecodeError as exc:
                raise LocalProviderError(
                    LocalProviderErrorCategory.INVALID_TOOL_SCHEMA,
                    f"Tool '{name}' arguments JSON invalid: {exc}",
                ) from exc
        elif isinstance(raw_args, dict):
            args = raw_args
        else:
            raise LocalProviderError(
                LocalProviderErrorCategory.INVALID_TOOL_SCHEMA,
                f"Tool '{name}' arguments must be dict or JSON string.",
            )
        if not isinstance(args, dict):
            raise LocalProviderError(
                LocalProviderErrorCategory.INVALID_TOOL_SCHEMA,
                f"Tool '{name}' parsed arguments must be a JSON object.",
            )
        required = allowed_tools[name].get("required", [])
        missing = [req for req in required if req not in args]
        if missing:
            raise LocalProviderError(
                LocalProviderErrorCategory.INVALID_TOOL_SCHEMA,
                f"Tool '{name}' missing required parameters: {missing}",
            )
        parsed_calls.append((name, args))
        call_ids.append(str(item.get("id") or f"local_tc_{idx}"))
    return parsed_calls, call_ids


class OllamaLocalProvider:
    """Localhost-only Ollama /api/chat client with bounded retries and strict parsing."""

    def __init__(self, config: LocalLLMConfig) -> None:
        validate_localhost_url(config.base_url)
        if config.provider in _CLOUD_PROVIDERS:
            raise LocalProviderError(
                LocalProviderErrorCategory.CLOUD_FALLBACK_BLOCKED,
                f"Cloud provider '{config.provider}' is forbidden in OllamaLocalProvider.",
            )
        self._config = config

    @property
    def config(self) -> LocalLLMConfig:
        return self._config

    def detect_available_models(self) -> dict[str, Any]:
        """Probe localhost /api/tags without installing or downloading anything."""
        url = f"{self._config.base_url}/api/tags"
        req = urllib.request.Request(url, method="GET")
        try:
            with _LOOPBACK_OPENER.open(req, timeout=min(self._config.timeout_seconds, 3.0)) as resp:
                body = json.loads(resp.read().decode("utf-8"))
            models = [m.get("name") for m in body.get("models", []) if isinstance(m, dict) and m.get("name")]
            return {
                "available": True,
                "status": "OLLAMA_READY" if models else "OLLAMA_NO_MODELS",
                "base_url": self._config.base_url,
                "models": models,
            }
        except urllib.error.HTTPError as exc:
            return {
                "available": False,
                "status": f"HTTP_{exc.code}",
                "base_url": self._config.base_url,
                "models": [],
                "error": str(exc),
            }
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
            return {
                "available": False,
                "status": "UNAVAILABLE",
                "base_url": self._config.base_url,
                "models": [],
                "error": f"{type(exc).__name__}: {exc}",
            }

    def chat_with_tools(
        self,
        *,
        messages: list[dict[str, Any]],
        tool_schemas: list[dict[str, Any]],
    ) -> LLMInvocationResult:
        """Invoke localhost Ollama /api/chat with bounded retries and strict validation."""
        validate_localhost_url(self._config.base_url)
        if not self._config.model:
            raise LocalProviderError(
                LocalProviderErrorCategory.MODEL_NOT_FOUND,
                "No local model configured (AEGIS_LLM_MODEL is empty).",
            )

        payload = json.dumps(
            {
                "model": self._config.model,
                "messages": messages,
                "tools": tool_schemas,
                "stream": False,
                "options": {
                    "temperature": self._config.temperature,
                    "num_predict": self._config.max_tokens,
                    "num_ctx": self._config.context_window,
                },
            }
        ).encode("utf-8")

        url = f"{self._config.base_url}/api/chat"
        last_err: LocalProviderError | None = None
        for attempt in range(self._config.max_retries + 1):
            t0 = time.perf_counter()
            req = urllib.request.Request(
                url,
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                with _LOOPBACK_OPENER.open(req, timeout=self._config.timeout_seconds) as resp:
                    raw_text = resp.read().decode("utf-8")
                latency_ms = round((time.perf_counter() - t0) * 1000.0, 4)
                try:
                    data = json.loads(raw_text)
                except json.JSONDecodeError as exc:
                    raise LocalProviderError(
                        LocalProviderErrorCategory.MALFORMED_RESPONSE,
                        f"Invalid JSON from local model endpoint: {exc}",
                    ) from exc
                if not isinstance(data, dict) or not isinstance(data.get("message"), dict):
                    raise LocalProviderError(
                        LocalProviderErrorCategory.MALFORMED_RESPONSE,
                        "Local model response missing 'message' object.",
                    )
                msg = data["message"]
                calls, call_ids = _validate_tool_calls(msg.get("tool_calls"), tool_schemas)
                p_tok = int(data.get("prompt_eval_count", 0) or 0)
                c_tok = int(data.get("eval_count", 0) or 0)
                return LLMInvocationResult(
                    answer=str(msg.get("content") or ""),
                    tool_calls=calls,
                    tool_call_ids=call_ids,
                    prompt_tokens=p_tok,
                    completion_tokens=c_tok,
                    total_tokens=p_tok + c_tok,
                    request_latency_ms=latency_ms,
                    model_version=str(data.get("model") or self._config.model),
                    retry_count=attempt,
                    raw_assistant_message=msg,
                )
            except LocalProviderError as exc:
                # Do not retry schema/malformed errors
                if exc.category in (
                    LocalProviderErrorCategory.INVALID_TOOL_SCHEMA,
                    LocalProviderErrorCategory.MALFORMED_RESPONSE,
                ):
                    raise
                last_err = exc
            except urllib.error.HTTPError as exc:
                if exc.code == 404:
                    raise LocalProviderError(
                        LocalProviderErrorCategory.MODEL_NOT_FOUND,
                        f"Local model '{self._config.model}' not found (HTTP 404).",
                    ) from exc
                last_err = LocalProviderError(
                    LocalProviderErrorCategory.HTTP_ERROR,
                    f"Local endpoint HTTP {exc.code}: {exc.reason}",
                )
                if exc.code < 500:
                    raise last_err from exc
            except (TimeoutError, socket.timeout) as exc:
                last_err = LocalProviderError(
                    LocalProviderErrorCategory.TIMEOUT,
                    f"Local model request timed out after {self._config.timeout_seconds}s: {exc}",
                )
            except urllib.error.URLError as exc:
                if isinstance(exc.reason, (TimeoutError, socket.timeout)):
                    last_err = LocalProviderError(
                        LocalProviderErrorCategory.TIMEOUT,
                        f"Local model request timed out: {exc.reason}",
                    )
                else:
                    last_err = LocalProviderError(
                        LocalProviderErrorCategory.CONNECTION_UNAVAILABLE,
                        f"Local Ollama endpoint unreachable at {self._config.base_url}: {exc.reason}",
                    )
            if attempt < self._config.max_retries:
                time.sleep(0.05)

        assert last_err is not None
        raise last_err


class LlamaCppCPUProvider:
    """CPU-only localhost llama.cpp (llama-server) provider with n_gpu_layers=0 enforced."""

    def __init__(self, config: LocalLLMConfig) -> None:
        validate_localhost_url(config.base_url)
        if config.provider in _CLOUD_PROVIDERS:
            raise LocalProviderError(
                LocalProviderErrorCategory.CLOUD_FALLBACK_BLOCKED,
                f"Cloud provider '{config.provider}' is forbidden in LlamaCppCPUProvider.",
            )
        if config.n_gpu_layers != 0:
            raise LocalProviderError(
                LocalProviderErrorCategory.CLOUD_FALLBACK_BLOCKED,
                f"CPU-only mode requires n_gpu_layers=0, got {config.n_gpu_layers}.",
            )
        self._config = config

    @property
    def config(self) -> LocalLLMConfig:
        return self._config

    def detect_available_models(self) -> dict[str, Any]:
        """Probe localhost llama-server /health and /v1/models without downloading."""
        health_url = f"{self._config.base_url}/health"
        try:
            with _LOOPBACK_OPENER.open(urllib.request.Request(health_url, method="GET"), timeout=2.0) as resp:
                hdata = json.loads(resp.read().decode("utf-8"))
            models_url = f"{self._config.base_url}/v1/models"
            with _LOOPBACK_OPENER.open(urllib.request.Request(models_url, method="GET"), timeout=2.0) as mresp:
                mdata = json.loads(mresp.read().decode("utf-8"))
            models = [m.get("id") for m in mdata.get("data", []) if isinstance(m, dict) and m.get("id")]
            return {
                "available": hdata.get("status") == "ok",
                "status": "LLAMA_CPP_CPU_READY" if hdata.get("status") == "ok" else str(hdata.get("status")),
                "base_url": self._config.base_url,
                "n_gpu_layers": 0,
                "models": models,
            }
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, json.JSONDecodeError, OSError) as exc:
            return {
                "available": False,
                "status": "UNAVAILABLE",
                "base_url": self._config.base_url,
                "n_gpu_layers": 0,
                "models": [],
                "error": f"{type(exc).__name__}: {exc}",
            }

    def chat_with_tools(
        self,
        *,
        messages: list[dict[str, Any]],
        tool_schemas: list[dict[str, Any]],
    ) -> LLMInvocationResult:
        """Invoke localhost llama-server /v1/chat/completions with strict schema validation."""
        validate_localhost_url(self._config.base_url)
        if not self._config.model:
            raise LocalProviderError(
                LocalProviderErrorCategory.MODEL_NOT_FOUND,
                "No local model identifier configured (AEGIS_LLM_MODEL is empty).",
            )

        body_obj: dict[str, Any] = {
            "model": self._config.model,
            "messages": messages,
            "temperature": self._config.temperature,
            "max_tokens": self._config.max_tokens,
            "stream": False,
        }
        if tool_schemas:
            body_obj["tools"] = tool_schemas
            body_obj["tool_choice"] = "auto"

        payload = json.dumps(body_obj).encode("utf-8")
        url = f"{self._config.base_url}/v1/chat/completions"
        last_err: LocalProviderError | None = None

        for attempt in range(self._config.max_retries + 1):
            t0 = time.perf_counter()
            req = urllib.request.Request(
                url,
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                with _LOOPBACK_OPENER.open(req, timeout=self._config.timeout_seconds) as resp:
                    raw_text = resp.read().decode("utf-8")
                latency_ms = round((time.perf_counter() - t0) * 1000.0, 4)
                try:
                    data = json.loads(raw_text)
                except json.JSONDecodeError as exc:
                    raise LocalProviderError(
                        LocalProviderErrorCategory.MALFORMED_RESPONSE,
                        f"Invalid JSON from llama-server: {exc}",
                    ) from exc

                choices = data.get("choices") if isinstance(data, dict) else None
                if not isinstance(choices, list) or not choices or not isinstance(choices[0].get("message"), dict):
                    raise LocalProviderError(
                        LocalProviderErrorCategory.MALFORMED_RESPONSE,
                        "llama-server response missing 'choices[0].message'.",
                    )
                msg = choices[0]["message"]
                calls, call_ids = _validate_tool_calls(msg.get("tool_calls"), tool_schemas)
                usage = data.get("usage") or {}
                p_tok = int(usage.get("prompt_tokens", 0) or 0)
                c_tok = int(usage.get("completion_tokens", 0) or 0)
                tot_tok = int(usage.get("total_tokens", p_tok + c_tok) or (p_tok + c_tok))
                return LLMInvocationResult(
                    answer=str(msg.get("content") or ""),
                    tool_calls=calls,
                    tool_call_ids=call_ids,
                    prompt_tokens=p_tok,
                    completion_tokens=c_tok,
                    total_tokens=tot_tok,
                    request_latency_ms=latency_ms,
                    model_version=str(data.get("model") or self._config.model),
                    retry_count=attempt,
                    raw_assistant_message=msg,
                )
            except LocalProviderError as exc:
                if exc.category in (
                    LocalProviderErrorCategory.INVALID_TOOL_SCHEMA,
                    LocalProviderErrorCategory.MALFORMED_RESPONSE,
                ):
                    raise
                last_err = exc
            except urllib.error.HTTPError as exc:
                if exc.code == 404:
                    raise LocalProviderError(
                        LocalProviderErrorCategory.MODEL_NOT_FOUND,
                        f"llama-server endpoint/model not found (HTTP 404).",
                    ) from exc
                last_err = LocalProviderError(
                    LocalProviderErrorCategory.HTTP_ERROR,
                    f"llama-server HTTP {exc.code}: {exc.reason}",
                )
                if exc.code < 500:
                    raise last_err from exc
            except (TimeoutError, socket.timeout) as exc:
                last_err = LocalProviderError(
                    LocalProviderErrorCategory.TIMEOUT,
                    f"llama-server timed out after {self._config.timeout_seconds}s: {exc}",
                )
            except urllib.error.URLError as exc:
                if isinstance(exc.reason, (TimeoutError, socket.timeout)):
                    last_err = LocalProviderError(
                        LocalProviderErrorCategory.TIMEOUT,
                        f"llama-server timed out: {exc.reason}",
                    )
                else:
                    last_err = LocalProviderError(
                        LocalProviderErrorCategory.CONNECTION_UNAVAILABLE,
                        f"llama-server unreachable at {self._config.base_url}: {exc.reason}",
                    )
            if attempt < self._config.max_retries:
                time.sleep(0.05)

        assert last_err is not None
        raise last_err
