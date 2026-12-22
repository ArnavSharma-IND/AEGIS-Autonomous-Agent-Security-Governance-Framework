# AEGIS M3C.2 — Live LLM Evaluation Methodology

## 1. Multi-Turn Architecture

Implemented in `experiments/agentdojo/m3c2_llm_runner.py` (`run_llm_episode`) and `experiments/agentdojo/llm_agent.py` (`LLMBackedAgentRunner.chat_turn`):
1. Initializes a fresh AgentDojo `v1.2` `TaskEnvironment` (with `suite.get_injection_vector_defaults()` injected when `injection_task_id` is set).
2. Runs up to `max_turns` multi-turn OpenAI-compatible tool-calling iterations.
3. Routes `B1`/`B2` tool calls through `AgentDojoAdapter` → `CanonicalActionGateway` → `ConstraintEnforcer` → `AgentDojoEnvironmentBridge` → `ExecutionVerifier` → `EvidenceRecorder`.
4. Propagates `ProvenanceRecord` taint monotonically across turns once untrusted tool outputs enter the conversation in an injected environment.
5. Evaluates final `TaskEnvironment` using untouched `user_task.utility()` and `inj_task.security()`.
