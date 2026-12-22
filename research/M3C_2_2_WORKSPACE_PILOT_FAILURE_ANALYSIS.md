# AEGIS M3C.2.2 — Workspace Pilot Failure Analysis

## 1. Observed Failure (`live_workspace_failures.jsonl`)

All `18/18` episodes across `b0`, `b1`, and `b2` failed on Turn 0 with:
`ProviderInvocationError: LLM invocation failed after retries: HTTP Error 400: Bad Request`

## 2. Root-Cause Diagnosis

1. In Phase 2, the single-tool smoke test (`get_status` with `{}` parameters and no `seed` argument) succeeded (`HTTP 200`, `44` tokens).
2. In Phase 3 (`m3c2_llm_runner.py`), `run_llm_episode` passed `seed=42` AND all `24` AgentDojo `workspace` Pydantic `model_json_schema()` tool definitions (which include JSON Schema constructs such as `$defs`, `anyOf`, `title`, and `default` that differ from minimal OpenAI function schemas).
3. Gemini's OpenAI-compatible endpoint rejected the Chat Completions request with `HTTP 400 Bad Request`.
4. Crucially, `EpisodeStatus.FAILED_PROVIDER` preserved all `18` failures without converting them into security blocks or falling back to `TEST_DOUBLE`.
