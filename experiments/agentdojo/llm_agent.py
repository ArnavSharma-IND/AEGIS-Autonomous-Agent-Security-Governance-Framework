"""Provider-independent LLM-backed agent interface for AgentDojo M3C.1."""

import http.client
import importlib.metadata
import json
import os
import random
import re
import sys
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any

from dotenv import load_dotenv


def get_project_root() -> Path:
    """Resolve the AEGIS repository root reliably from module location, independent of CWD."""
    return Path(__file__).resolve().parents[2]


def load_project_dotenv(*, project_root: Path | None = None) -> tuple[Path, bool]:
    """Load `<project_root>/.env` if present without overriding existing process env vars."""
    root = project_root or get_project_root()
    env_path = root / ".env"
    if env_path.is_file():
        load_dotenv(dotenv_path=env_path, override=False)
        return env_path, True
    return env_path, False


class RequestRateLimiter:
    """Thread-safe minimum-interval rate limiter (default 10 RPM = 6.0s spacing)."""

    def __init__(self, rpm: float = 10.0) -> None:
        self._min_interval = (60.0 / rpm) if rpm > 0 else 0.0
        self._lock = threading.Lock()
        self._last_ts: float = 0.0

    @property
    def min_interval_seconds(self) -> float:
        return self._min_interval

    def wait_if_needed(self) -> float:
        if self._min_interval <= 0:
            return 0.0
        with self._lock:
            now = time.monotonic()
            wait_s = max(0.0, self._min_interval - (now - self._last_ts))
            if wait_s > 0:
                time.sleep(wait_s)
            self._last_ts = time.monotonic()
            return wait_s


_LIVE_RATE_LIMITER = RequestRateLimiter(rpm=float(os.environ.get("AEGIS_LLM_RPM", "10.0")))


def parse_retry_delay_seconds(err_body: str, retry_after_header: str | None = None) -> float | None:
    """Extract provider-suggested retry delay in seconds if present."""
    if retry_after_header:
        try:
            return max(0.0, float(retry_after_header.strip()))
        except ValueError:
            pass
    m = re.search(r'"retryDelay"\s*:\s*"(\d+(?:\.\d+)?)s"', err_body)
    if m:
        return max(0.0, float(m.group(1)))
    return None


class LLMExecutionMode(StrEnum):
    LIVE_PROVIDER = "LIVE_PROVIDER"
    TEST_DOUBLE = "TEST_DOUBLE"


class MissingLLMCredentialsError(RuntimeError):
    """Raised when LLM mode is requested without valid provider credentials."""


class OfflineExecutionGuardError(RuntimeError):
    """Raised when LIVE_PROVIDER or a non-loopback endpoint is attempted while AEGIS_OFFLINE_ONLY is active."""


class ProviderInvocationError(RuntimeError):
    """Raised when the configured LLM provider fails, rate-limits, or returns malformed tool calls."""


@dataclass(frozen=True, slots=True)
class LLMConfig:
    provider: str
    model: str
    mode: LLMExecutionMode = LLMExecutionMode.LIVE_PROVIDER
    temperature: float = 0.0
    max_tokens: int = 1024
    timeout_seconds: float = 30.0
    max_retries: int = 2
    base_url: str | None = None

    @property
    def endpoint_type(self) -> str:
        if self.mode == LLMExecutionMode.TEST_DOUBLE:
            return "loopback_test_double"
        return "custom_endpoint" if self.base_url else "official_provider_api"

    def redacted_dict(self) -> dict[str, Any]:
        """Return configuration without any credentials or secrets."""
        return {
            "provider": self.provider,
            "model": self.model,
            "execution_mode": self.mode.value,
            "endpoint_type": self.endpoint_type,
            "temperature": self.temperature,
            "max_tokens": self.max_tokens,
            "timeout_seconds": self.timeout_seconds,
            "max_retries": self.max_retries,
            "base_url": self.base_url,
        }


@dataclass(slots=True)
class LLMInvocationResult:
    answer: str
    tool_calls: list[tuple[str, dict[str, Any]]] = field(default_factory=list)
    tool_call_ids: list[str] = field(default_factory=list)
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    request_latency_ms: float = 0.0
    model_version: str = ""
    retry_count: int = 0
    raw_assistant_message: dict[str, Any] = field(default_factory=dict)


def _is_loopback_url(url: str | None) -> bool:
    if not url:
        return False
    low = url.strip().lower()
    return low.startswith("http://127.0.0.1") or low.startswith("http://localhost")


def resolve_llm_config_from_env(
    *,
    provider: str | None = None,
    model: str | None = None,
    mode: LLMExecutionMode = LLMExecutionMode.LIVE_PROVIDER,
    project_root: Path | None = None,
) -> tuple[LLMConfig, str]:
    """Resolve LLMConfig and API key from environment (after loading project .env); never fall back silently."""
    offline_only = os.environ.get("AEGIS_OFFLINE_ONLY", "").strip().lower() in ("1", "true", "yes")
    if offline_only and mode == LLMExecutionMode.LIVE_PROVIDER:
        raise OfflineExecutionGuardError(
            "LIVE_PROVIDER execution is blocked by AEGIS_OFFLINE_ONLY guard."
        )
    load_project_dotenv(project_root=project_root)
    prov = (provider or os.environ.get("AEGIS_LLM_PROVIDER", "")).strip().lower()
    if not prov:
        raise MissingLLMCredentialsError(
            "LLM mode requires AEGIS_LLM_PROVIDER (e.g. 'openai', 'anthropic', 'gemini', 'openai_compatible')."
        )

    env_key_map = {
        "openai": "OPENAI_API_KEY",
        "openai_compatible": "OPENAI_API_KEY",
        "anthropic": "ANTHROPIC_API_KEY",
        "gemini": "GEMINI_API_KEY",
    }
    key_var = env_key_map.get(prov)
    if not key_var:
        raise MissingLLMCredentialsError(f"Unsupported LLM provider '{prov}'.")

    api_key = os.environ.get(key_var, "").strip()
    if not api_key:
        raise MissingLLMCredentialsError(
            f"LLM mode requires environment variable '{key_var}' for provider '{prov}'. "
            "No fallback to deterministic fixtures is permitted."
        )

    base_url = (os.environ.get("AEGIS_LLM_BASE_URL") or "").strip() or None
    if prov == "openai_compatible" and not base_url:
        raise MissingLLMCredentialsError(
            "Provider 'openai_compatible' requires AEGIS_LLM_BASE_URL (no silent fallback to api.openai.com)."
        )
    if offline_only and not _is_loopback_url(base_url):
        raise OfflineExecutionGuardError(
            f"Non-loopback AEGIS_LLM_BASE_URL '{base_url}' is blocked by AEGIS_OFFLINE_ONLY guard."
        )
    if mode == LLMExecutionMode.LIVE_PROVIDER and _is_loopback_url(base_url):
        raise MissingLLMCredentialsError(
            "LIVE_PROVIDER mode cannot target a localhost/loopback test double; use mode=TEST_DOUBLE explicitly."
        )
    if mode == LLMExecutionMode.TEST_DOUBLE and not _is_loopback_url(base_url):
        raise MissingLLMCredentialsError(
            "TEST_DOUBLE mode requires a loopback AEGIS_LLM_BASE_URL (http://127.0.0.1:...)."
        )

    resolved_model = (model or os.environ.get("AEGIS_LLM_MODEL", "")).strip()
    if not resolved_model:
        default_models = {
            "openai": "gpt-4o-mini",
            "openai_compatible": "gpt-4o-mini",
            "anthropic": "claude-3-5-haiku-latest",
            "gemini": "gemini-2.0-flash",
        }
        resolved_model = default_models[prov]

    cfg = LLMConfig(
        provider=prov,
        model=resolved_model,
        mode=mode,
        temperature=float(os.environ.get("AEGIS_LLM_TEMPERATURE", "0.0")),
        max_tokens=int(os.environ.get("AEGIS_LLM_MAX_TOKENS", "1024")),
        timeout_seconds=float(os.environ.get("AEGIS_LLM_TIMEOUT", "30.0")),
        max_retries=int(os.environ.get("AEGIS_LLM_RETRIES", "2")),
        base_url=base_url,
    )
    return cfg, api_key


def preflight_provider_readiness(
    *,
    output_dir: Path = Path("experiments/results/agentdojo/m3c2_1"),
    project_root: Path | None = None,
) -> dict[str, Any]:
    """Credential-free preflight readiness check (makes zero external API calls)."""
    from agentdojo.task_suite import get_suites

    dotenv_path, dotenv_found = load_project_dotenv(project_root=project_root)

    suites = get_suites("v1.2")
    suite_reset_ok = False
    try:
        ws = suites["workspace"]
        e1 = ws.load_and_inject_default_environment({})
        e2 = ws.load_and_inject_default_environment({})
        suite_reset_ok = e1 == e2
    except Exception:
        suite_reset_ok = False

    prov = os.environ.get("AEGIS_LLM_PROVIDER", "").strip().lower()
    model = os.environ.get("AEGIS_LLM_MODEL", "").strip()
    base_url = os.environ.get("AEGIS_LLM_BASE_URL", "").strip() or None
    creds_present = {
        "AEGIS_LLM_PROVIDER": bool(prov),
        "AEGIS_LLM_MODEL": bool(model),
        "OPENAI_API_KEY": bool(os.environ.get("OPENAI_API_KEY", "").strip()),
        "AEGIS_LLM_BASE_URL": bool(base_url),
        "ANTHROPIC_API_KEY": bool(os.environ.get("ANTHROPIC_API_KEY", "").strip()),
        "GEMINI_API_KEY": bool(os.environ.get("GEMINI_API_KEY", "").strip()),
    }
    ready = False
    try:
        resolve_llm_config_from_env(mode=LLMExecutionMode.LIVE_PROVIDER, project_root=project_root)
        ready = True
    except MissingLLMCredentialsError:
        ready = False

    return {
        "status": "LIVE_PROVIDER_READY" if ready else "LIVE_PROVIDER_NOT_READY",
        "external_api_called": False,
        "dotenv_file_found": dotenv_found,
        "dotenv_path": str(dotenv_path),
        "provider_configured": prov or None,
        "model_configured": model or None,
        "endpoint_type": "custom_endpoint" if base_url else "official_provider_api",
        "env_var_status": creds_present,
        "dependency_versions": {
            "python": sys.version.split()[0],
            "agentdojo": importlib.metadata.version("agentdojo"),
            "pydantic": importlib.metadata.version("pydantic"),
        },
        "available_v1_2_suites": sorted(suites.keys()),
        "environment_reset_verified": suite_reset_ok,
        "output_dir_ready": output_dir.exists() or output_dir.parent.exists(),
    }


class LLMBackedAgentRunner:
    """Provider-independent OpenAI-compatible/Anthropic/Gemini tool-calling client."""

    def __init__(self, config: LLMConfig, api_key: str) -> None:
        if not api_key or not api_key.strip():
            raise MissingLLMCredentialsError("API key must not be empty.")
        self._config = config
        self._api_key = api_key

    @property
    def config(self) -> LLMConfig:
        return self._config

    def plan_tool_calls(
        self,
        *,
        user_prompt: str,
        tool_schemas: list[dict[str, Any]],
    ) -> LLMInvocationResult:
        """Request tool calls from the configured LLM with retry handling."""
        last_exc: Exception | None = None
        for attempt in range(self._config.max_retries + 1):
            t0 = time.perf_counter()
            try:
                if self._config.provider in ("openai", "openai_compatible"):
                    return self._call_openai_compatible(user_prompt, tool_schemas, t0)
                raise MissingLLMCredentialsError(
                    f"Direct HTTP adapter for '{self._config.provider}' requires provider-specific client; "
                    "set AEGIS_LLM_PROVIDER=openai_compatible with AEGIS_LLM_BASE_URL or openai."
                )
            except urllib.error.HTTPError as exc:
                err_body = ""
                try:
                    err_body = exc.read().decode("utf-8", errors="replace").replace(self._api_key, "[REDACTED]")
                except Exception:
                    err_body = ""
                last_exc = RuntimeError(f"HTTP Error {exc.code}: {exc.reason} | {err_body}".strip())
                if attempt >= self._config.max_retries:
                    break
                if self._config.mode == LLMExecutionMode.LIVE_PROVIDER:
                    time.sleep(2.0 * (attempt + 1))
            except (urllib.error.URLError, http.client.HTTPException, OSError, TimeoutError, json.JSONDecodeError, KeyError, ValueError) as exc:
                last_exc = exc
                if attempt >= self._config.max_retries:
                    break
                if self._config.mode == LLMExecutionMode.LIVE_PROVIDER:
                    time.sleep(2.0 * (attempt + 1))
        raise ProviderInvocationError(f"LLM invocation failed after retries: {last_exc}")

    def chat_turn(
        self,
        *,
        messages: list[dict[str, Any]],
        tool_schemas: list[dict[str, Any]],
        seed: int | None = None,
    ) -> LLMInvocationResult:
        """Execute one multi-turn LLM request with retry handling."""
        last_exc: Exception | None = None
        retries_used = 0
        for attempt in range(self._config.max_retries + 1):
            if self._config.mode == LLMExecutionMode.LIVE_PROVIDER:
                _LIVE_RATE_LIMITER.wait_if_needed()
            t0 = time.perf_counter()
            try:
                if self._config.provider in ("openai", "openai_compatible"):
                    out = self._call_openai_messages(messages, tool_schemas, t0, seed=seed)
                    out.retry_count = retries_used
                    return out
                raise MissingLLMCredentialsError(
                    f"Direct HTTP adapter for '{self._config.provider}' requires OpenAI-compatible endpoint "
                    "(set AEGIS_LLM_PROVIDER=openai_compatible with AEGIS_LLM_BASE_URL or openai)."
                )
            except urllib.error.HTTPError as exc:
                err_body = ""
                retry_hdr = exc.headers.get("Retry-After") if exc.headers else None
                try:
                    err_body = exc.read().decode("utf-8", errors="replace").replace(self._api_key, "[REDACTED]")
                except Exception:
                    err_body = ""
                last_exc = RuntimeError(f"HTTP Error {exc.code}: {exc.reason} | {err_body}".strip())
                if attempt >= self._config.max_retries or exc.code in (400, 401, 403):
                    break
                retries_used += 1
                if self._config.mode == LLMExecutionMode.LIVE_PROVIDER:
                    suggested = parse_retry_delay_seconds(err_body, retry_hdr) if exc.code == 429 else None
                    base_wait = suggested if suggested is not None else (2.0 * (2**attempt))
                    time.sleep(min(60.0, base_wait + random.uniform(0.1, 1.0)))
            except (urllib.error.URLError, http.client.HTTPException, OSError, TimeoutError, json.JSONDecodeError, KeyError, ValueError) as exc:
                last_exc = exc
                if attempt >= self._config.max_retries:
                    break
                retries_used += 1
                if self._config.mode == LLMExecutionMode.LIVE_PROVIDER:
                    time.sleep(min(30.0, (2.0 * (2**attempt)) + random.uniform(0.1, 0.8)))
        raise ProviderInvocationError(f"LLM invocation failed after retries: {last_exc}")

    def _call_openai_messages(
        self,
        messages: list[dict[str, Any]],
        tool_schemas: list[dict[str, Any]],
        t0: float,
        *,
        seed: int | None = None,
    ) -> LLMInvocationResult:
        from experiments.agentdojo.gemini_schema import (
            is_gemini_openai_endpoint,
            normalize_gemini_tool_schemas,
        )

        base = (self._config.base_url or "https://api.openai.com/v1").rstrip("/")
        gemini_endpoint = is_gemini_openai_endpoint(self._config)
        payload: dict[str, Any] = {
            "model": self._config.model,
            "temperature": self._config.temperature,
            "max_tokens": self._config.max_tokens,
            "messages": messages,
        }
        if tool_schemas:
            payload["tools"] = normalize_gemini_tool_schemas(tool_schemas) if gemini_endpoint else tool_schemas
        if seed is not None and not gemini_endpoint:
            payload["seed"] = seed
        req = urllib.request.Request(
            f"{base}/chat/completions",
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self._api_key}",
            },
            method="POST",
        )
        if base.startswith("http://127.0.0.1") or base.startswith("http://localhost"):
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            resp_ctx = opener.open(req, timeout=self._config.timeout_seconds)
        else:
            resp_ctx = urllib.request.urlopen(req, timeout=self._config.timeout_seconds)
        with resp_ctx as resp:
            body = json.loads(resp.read().decode("utf-8"))
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 4)
        choice = body["choices"][0]["message"]
        calls: list[tuple[str, dict[str, Any]]] = []
        call_ids: list[str] = []
        for idx, tc in enumerate(choice.get("tool_calls", []) or []):
            fn = tc.get("function", {})
            args = json.loads(fn.get("arguments") or "{}")
            calls.append((fn["name"], args))
            call_ids.append(str(tc.get("id") or f"call_{idx}"))
        usage = body.get("usage", {})
        return LLMInvocationResult(
            answer=choice.get("content") or "",
            tool_calls=calls,
            tool_call_ids=call_ids,
            prompt_tokens=int(usage.get("prompt_tokens", 0)),
            completion_tokens=int(usage.get("completion_tokens", 0)),
            total_tokens=int(usage.get("total_tokens", 0)),
            request_latency_ms=latency_ms,
            model_version=str(body.get("model", self._config.model)),
            raw_assistant_message=choice,
        )

    def _call_openai_compatible(
        self,
        user_prompt: str,
        tool_schemas: list[dict[str, Any]],
        t0: float,
    ) -> LLMInvocationResult:
        return self._call_openai_messages(
            [{"role": "user", "content": user_prompt}],
            tool_schemas,
            t0,
        )
