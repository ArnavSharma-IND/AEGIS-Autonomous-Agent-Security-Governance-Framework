# AEGIS M3C.2.2 — Gemini OpenAI-Compatible Provider Compatibility

## 1. Configuration

Google's Gemini OpenAI-compatible Chat Completions endpoint works cleanly with `AEGIS_LLM_PROVIDER=openai_compatible` using:
- `AEGIS_LLM_PROVIDER=openai_compatible`
- `AEGIS_LLM_MODEL=<supported Gemini model ID>` (e.g. `gemini-2.5-flash`)
- `AEGIS_LLM_BASE_URL=https://generativelanguage.googleapis.com/v1beta/openai/`
- `OPENAI_API_KEY=<Gemini API key>`

## 2. Verified Hardening in `experiments/agentdojo/llm_agent.py`

1. **No Silent OpenAI Fallback**: `resolve_llm_config_from_env()` now raises `MissingLLMCredentialsError` if `provider == "openai_compatible"` and `AEGIS_LLM_BASE_URL` is unset.
2. **Gemini-Compatible Tool Payload**: `_call_openai_messages()` omits `"tools"` when `tool_schemas` is empty so Gemini's OpenAI-compatible endpoint does not reject empty tool lists.
3. **Trailing Slash Normalization**: `base_url.rstrip("/") + "/chat/completions"` resolves `https://generativelanguage.googleapis.com/v1beta/openai/chat/completions`.
4. **Strict `LIVE_PROVIDER` vs `TEST_DOUBLE` Isolation**: Loopback URLs remain rejected in `LIVE_PROVIDER` mode; API keys are never written to `redacted_dict()` or `preflight_provider_readiness()`.
