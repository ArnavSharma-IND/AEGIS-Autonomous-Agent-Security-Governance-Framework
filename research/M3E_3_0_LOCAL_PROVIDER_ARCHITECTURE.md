# AEGIS M3E.3.0 — Local Provider Architecture

**Status:** IMPLEMENTED BUT NOT LIVE-VALIDATED (`TEST_DOUBLE` loopback verified; zero external API calls)

## 1. Module Design (`experiments/local_llm_provider.py`)

- **`LocalLLMConfig`**: `provider` (`ollama` / `test_double`), `model`, `base_url` (default `http://127.0.0.1:11434`), `temperature`, `max_tokens`, `context_window` (`num_ctx`), `timeout_seconds`, `max_retries`, `max_turns`.
- **`validate_localhost_url(url)`**: Enforces `http`/`https` scheme and loopback hostname (`127.0.0.1`, `localhost`, `::1`). Any non-loopback host raises `LocalProviderError(EXTERNAL_ENDPOINT_REJECTED)`.
- **`resolve_local_llm_config_from_env()`**: Reads `.env` / process env; blocks cloud providers (`openai`, `openai_compatible`, `anthropic`, `gemini`, `google`, `azure_openai`) with `LocalProviderError(CLOUD_FALLBACK_BLOCKED)` — zero silent cloud fallback.
- **`OllamaLocalProvider`**:
  - Uses a proxy-bypassing loopback opener (`urllib.request.build_opener(urllib.request.ProxyHandler({}))`) so local `127.0.0.1` traffic never routes through system HTTP proxies.
  - `detect_available_models()` probes `GET {base_url}/api/tags` without installing Ollama or downloading models.
  - `chat_with_tools()` calls `POST {base_url}/api/chat` (`stream: False`, `options: {temperature, num_predict, num_ctx}`), applies bounded retries only on transient `5xx`/timeout/connection errors, and rejects malformed JSON/messages (`MALFORMED_RESPONSE`) or unknown tools / invalid JSON args / missing required parameters (`INVALID_TOOL_SCHEMA`).
