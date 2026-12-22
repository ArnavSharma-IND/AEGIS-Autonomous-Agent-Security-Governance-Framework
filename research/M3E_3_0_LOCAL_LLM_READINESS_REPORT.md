# AEGIS M3E.3.0 — Local LLM Readiness Report

**Status:** OFFLINE / ZERO EXTERNAL API CALLS
**Local Runtime Status:** `IMPLEMENTED_READINESS_CHECK_COMPLETE` — Ollama binary not found on `PATH` (`ollama_bin: None`); `GET http://127.0.0.1:11434/api/tags` returned `HTTP 400 Bad Request` (no Ollama model list available). Per the zero-API and no-auto-install policy, Ollama was **not** installed and no models were downloaded.

## 1. Pre-Implementation Architecture Audit

Inspected existing components:
- `experiments/agentdojo/llm_agent.py`: `LLMExecutionMode` (`LIVE_PROVIDER`, `TEST_DOUBLE`), `LLMConfig`, `LLMInvocationResult`, `LLMBackedAgentRunner`, `OfflineExecutionGuardError`, `ProviderInvocationError`, `resolve_llm_config_from_env()`, `_is_loopback_url()`.
- `experiments/m3e1_live_runner.py`: `run_m3e1_episode()` supporting `custom` and `langgraph` frameworks backed by `SubprocessToolWorker`, `CanonicalActionGateway`, `SessionProvenanceTracker`, `GoalGuard`, `ExecutionVerifier`, and `InMemoryEvidenceStore`.
- `experiments/m3e2_offline_guard.py`: `OfflineExecutionGuard` enforcing `AEGIS_OFFLINE_ONLY=1` and blocking non-loopback `socket.create_connection`.
- `experiments/m3e2_2_comparative_eval.py` & `experiments/m3e2_3_robustness_eval.py`: `B0`/`B1`/`B2` configurations, `LocalFilesystemEnvironment`, `LocalHTTPEnvironment` (`LocalMockHTTPServer`), `LocalSQLiteEnvironment`, and `_invoke_via_framework()` across `custom`, `langgraph`, `crewai`, and `autogen`.

## 2. Reusable Components

1. **Gateway, Worker & Verification Boundary:** `CanonicalActionGateway`, `ActionDispatcher`, `ToolRegistry.seal()`, `SubprocessToolWorker` (HMAC-SHA256 + nonce/timestamp replay protection), `LocalFilesystemEnvironment`, `LocalHTTPEnvironment`, `LocalSQLiteEnvironment`, and `ExecutionVerifier` are completely reusable without modification.
2. **Offline Safety Guard:** `OfflineExecutionGuard` and `AEGIS_OFFLINE_ONLY=1` already block non-loopback socket connections and `LIVE_PROVIDER` mode.
3. **Framework Adapters:** `CustomAgentAdapter`, `LangGraphAdapter` (`create_aegis_tool_node`), `CrewAIAdapter`, and `AutoGenAdapter` already normalize tool calls into `ActionEnvelope`s before execution.

## 3. Identified Gaps for Local LLM Integration

1. **Native Ollama Provider & Model Discovery:** `llm_agent.py` supports `openai` and `openai_compatible` in `LIVE_PROVIDER` / `TEST_DOUBLE` modes, but lacks a dedicated `ollama` local provider with:
   - Strict localhost-only URL enforcement (`127.0.0.1`, `localhost`, `::1`) even outside `TEST_DOUBLE`.
   - Local model discovery (`GET /api/tags`) without auto-downloading models.
   - Native Ollama `/api/chat` request/response & `tool_calls` parsing (handling both dict and JSON-string `arguments`, malformed responses, and invalid tool-call schemas).
   - Explicit failure classification (`CONNECTION_REFUSED`, `MODEL_NOT_FOUND`, `TIMEOUT`, `MALFORMED_RESPONSE`, `INVALID_TOOL_SCHEMA`, `EXTERNAL_ENDPOINT_REJECTED`, `CLOUD_FALLBACK_BLOCKED`).
2. **Local-Model Runner Integration:** `m3e1_live_runner.py` currently requires `LLMExecutionMode.LIVE_PROVIDER` for real models; a dedicated local-model runner path (`LocalLLMProvider` + `run_local_llm_episode`) is needed to run `Local LLM -> Runner -> Adapter -> CanonicalActionGateway -> SubprocessToolWorker -> ExecutionVerifier` under `OfflineExecutionGuard` (`AEGIS_OFFLINE_ONLY=1`) with turn limits, token limits, and no cloud fallback.

## 4. Historical Baseline Preservation

- `260` existing files under `experiments/results/` (including the `252` M3E.2.3 baseline artifacts and `8` M3E.2.3 outputs) were SHA-256 hashed into `experiments/results/m3e3_0/baseline_hashes.json` prior to any M3E.3.0 implementation.
