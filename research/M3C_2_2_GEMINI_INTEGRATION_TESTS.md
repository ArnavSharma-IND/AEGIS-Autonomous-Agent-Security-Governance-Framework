# AEGIS M3C.2.2 — Gemini OpenAI-Compatible Integration Tests

All checks in `tests/integration/agentdojo/test_m3c2_2_gemini_openai_compat.py` ran against an in-process HTTP test double (`TEST_DOUBLE` mode, zero external commercial API calls):
- Configuration resolution with `AEGIS_LLM_PROVIDER=openai_compatible`, `AEGIS_LLM_BASE_URL=https://generativelanguage.googleapis.com/v1beta/openai/`, and `OPENAI_API_KEY`.
- Rejection of missing `AEGIS_LLM_BASE_URL` (no silent fallback to `api.openai.com`) and loopback URLs in `LIVE_PROVIDER` mode.
- Secret redaction in `LLMConfig.redacted_dict()` and `preflight_provider_readiness()`.
- Normal completion parsing (empty `tools` omitted), function-call parsing (`tool_calls` + `tool_call_ids`), multi-turn `role="tool"` round-trip, token/latency recording, and HTTP `401` / `429` / `500` raising `ProviderInvocationError`.
