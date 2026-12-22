# AEGIS Milestone 3C.2.2 — Workspace Pilot Final Report

## 1. Executive Summary & Recommendation

**Final Recommendation: `REVISE`**

Do **not** expand to `banking`, `slack`, or `travel`. All `18/18` scheduled live `gemini-2.5-flash` Workspace episodes failed with `FAILED_PROVIDER` (`HTTP Error 400: Bad Request`) on Turn 0 when sending the full 24-tool AgentDojo `workspace` schema + `seed=42` to Gemini's OpenAI-compatible endpoint.

## 2. Verified Facts vs. Unverified Aspects

- **Live Provider Observations**: `18/18` `FAILED_PROVIDER` (`HTTP 400 Bad Request`); Phase 2 single-tool smoke test passed (`44` tokens, `4980.82 ms`).
- **Integrity Verified**: `matched_initial_state_equivalent = true`, `all_live_provider_mode = true`, `36/36` historical artifact hashes unchanged, zero API keys leaked.
- **Unverified Without Revision**: Live multi-turn `B0`/`B1`/`B2` security-utility comparison on `workspace` cannot be measured until the HTTP 400 request-schema incompatibility (`seed` / Pydantic `$defs`/`anyOf` tool schemas) is resolved.

## 3. Required Next Revision

1. Log/capture the HTTP 400 response body (without headers/keys) in `ProviderInvocationError` to pinpoint the exact rejected field (`seed` vs `$defs`/`anyOf` in AgentDojo tool schemas).
2. Normalize tool JSON schemas (inline `$defs`, strip unsupported JSON Schema keys) and omit `seed` for `custom_endpoint` / Gemini OpenAI-compatible requests, validate with 1 Workspace episode, and then re-run the 18-episode Workspace pilot.
