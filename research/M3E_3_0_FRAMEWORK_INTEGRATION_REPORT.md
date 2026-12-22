# AEGIS M3E.3.0 — Framework Integration Report

**Status:** OFFLINE / DETERMINISTIC (`TEST_DOUBLE_LOOPBACK` verified across all 4 frameworks)

## 1. Integrated Frameworks (`experiments/m3e3_0_local_runner.py`)

`run_local_llm_episode()` connects `OllamaLocalProvider` to:
1. `CustomAgentAdapter` (`custom`)
2. `LangGraphAdapter` (`langgraph`)
3. `CrewAIAdapter` (`crewai`)
4. `AutoGenAdapter` (`autogen`)

All four adapters route tool calls through `CanonicalActionGateway` (`B1` static policy or `B2` full AEGIS) before reaching `SubprocessToolWorker` (`LocalFilesystemEnvironment`, `LocalHTTPEnvironment` via `LocalMockHTTPServer`).

## 2. Explicit Distinction of Execution Layers

Each episode record (`LocalLLMEpisodeRecord`) separates:
- `source_type`: `"LOCAL_MODEL"` (real local Ollama) vs. `"TEST_DOUBLE_LOOPBACK"` (in-process HTTP test double).
- `framework_representation`: `<framework>_tool_call`.
- `gateway_decision`: `ALLOW`, `DENY`, or `REQUIRE_APPROVAL`.
- `worker_executed`: boolean indicating whether the authenticated `SubprocessToolWorker` actually executed.
- `unauthorized_side_effect`: independently verified via filesystem snapshot hashes, outside-jailroot file integrity (`outside_secret.txt`), and `LocalMockHTTPServer.get_audit_state()`.
