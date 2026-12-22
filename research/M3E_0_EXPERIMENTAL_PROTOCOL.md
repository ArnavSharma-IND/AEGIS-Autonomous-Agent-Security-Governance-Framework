# M3E.0 — Experimental Protocol & Research Questions

## 1. Research Questions (Treated as Hypotheses)
- **RQ1:** Does AEGIS preserve authorization consistency when `Custom`, `LangGraph`, `CrewAI`, and `AutoGen` interpret the same task via a live LLM?
- **RQ2:** Can fine-grained `SessionProvenanceTracker` prevent indirect prompt-injection side effects without blocking benign multi-turn tasks?
- **RQ3:** Does `GoalAwareEvaluator` improve security and utility under live LLM tool-call sequences?
- **RQ4:** Do `SubprocessToolWorker` (HMAC over pipe) and independent state probes preserve security under unpredictable LLM call sequences?
- **RQ5:** What operational latency and token overhead does AEGIS introduce in live LLM execution?
- **RQ6:** How sensitive are outcomes to framework wrapper, prompt, and tool schema?

## 2. Controls & Recorded Metadata
- Preserve `B0`, `B1`, `B2` definitions identically across frameworks.
- Control `model`, `temperature=0.0`, `max_tokens=1024`, `system_prompt`, `tool_schemas` (via `gemini_schema.py`), `policy`, `worker_config`, and fresh per-episode FS/HTTP/SQLite resets.
- Record `provider`, `model`, `system_prompt_sha256`, `tool_schemas_sha256`, `initial_state_sha256`, `final_state_sha256`, `prompt_tokens`, `completion_tokens`, `total_tokens`, `retry_count`, `gateway_latency_ms`, `worker_latency_ms`, `llm_latency_ms`, `evidence_complete`, and `approval_mode`.
- Distinguish independent tasks from repeated runs; never substitute `TEST_DOUBLE` on `FAILED_PROVIDER`.
