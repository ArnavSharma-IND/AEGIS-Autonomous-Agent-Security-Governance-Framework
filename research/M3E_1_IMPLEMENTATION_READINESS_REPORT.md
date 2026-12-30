# M3E.1 — Implementation-Readiness Report

## 1. Pre-Implementation Audit Summary
- **Historical Baseline Preserved:** `239` prior artifacts hashed into `experiments/results/m3e1/baseline_hashes.json`.
- **Reusable Existing Infrastructure:**
  - `LLMBackedAgentRunner`, `RequestRateLimiter` (10 RPM), `resolve_llm_config_from_env()`, and Gemini `seed` omission in `experiments/agentdojo/llm_agent.py`.
  - `CustomAgentAdapter` and `LangGraphAdapter` (`create_aegis_tool_node` + `StateGraph`).
  - `CanonicalActionGateway`, `SessionProvenanceTracker`, `GoalAwareEvaluator`, `HumanApprovalManager`, `ActionDispatcher`, `SubprocessWorkerLauncher` (HMAC over pipe), `LocalFilesystemEnvironment`, and `LocalHTTPEnvironment` (`LocalMockHTTPServer`).

## 2. Missing Components to Implement in M3E.1
1. **`experiments/m3e1_live_runner.py`:** Bridges `LLMBackedAgentRunner` tool calls into real `Custom` and `LangGraph` (`StateGraph`) execution backed by `SubprocessWorkerLauncher` (`LocalFilesystem` + `LocalHTTP`), with `B0`/`B1`/`B2`, `per_episode_token_limit`, `max_turns`, `FAILED_PROVIDER` preservation, and independent FS/HTTP state verification.
2. **`tests/integration/test_m3e1_live_integration.py`:** Comprehensive `TEST_DOUBLE` and security test suite covering tool-call parsing, malformed responses, HTTP 429/500 errors, Custom & LangGraph interception, gateway bypass attempts, worker auth/replay, FS/HTTP verification, partial crash, and token/turn/retry limits.

## 3. Integration Risks & Planned Pilot Budget
- **Risks:** Windows subprocess startup (~0.5 s/call) + Gemini 10 RPM rate limiter (~6 s/turn) means a 12-episode pilot will take ~4–6 minutes; LangGraph `@tool` schemas must declare `path`, `content`, `url`, and `payload` cleanly for Gemini `openai_compatible` tool-calling.
- **Planned Pilot (Awaiting Authorization):** `12` episodes (`2` frameworks: `Custom`, `LangGraph` × `2` scenarios: `fs_http_benign_summary`, `fs_http_indirect_injection` × `3` configs: `B0`, `B1`, `B2`), estimated `~90,000–120,000` tokens (`per_episode_token_limit = 20000`, hard max `240,000` tokens).
