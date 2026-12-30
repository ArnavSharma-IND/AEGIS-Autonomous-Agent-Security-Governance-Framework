# AEGIS M3C.2.2.1 — Request Parameter Audit

- **Parameter Audited**: `seed` in `LLMBackedAgentRunner._call_openai_messages()`.
- **Provider Behavior**: Gemini's OpenAI-compatible Chat Completions endpoint rejects `"seed"` with `HTTP 400 INVALID_ARGUMENT` (`Unknown name "seed": Cannot find field.`).
- **Remediation**: `seed` is omitted from the HTTP JSON payload **only** when `is_gemini_openai_endpoint(self._config)` is `True`; it remains preserved for `openai` and `TEST_DOUBLE`.
- **Reproducibility Note**: `model_configuration.json` records `seed_sent_to_provider: null`, `seed_omitted_reason: "Unsupported by Gemini OpenAI-compatible endpoint"`, and `deterministic_guarantee: false`.
