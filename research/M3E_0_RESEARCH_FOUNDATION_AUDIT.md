# M3E.0 — Research Foundation Audit

## 1. Established Baselines Across M3A–M3D.3
- **Core Gateway & Security Engines (M1–M3A):** `ActionEnvelope`, `LocalPrincipalAuthenticator`, `ProvenanceEvaluator`, `DelegationEvaluator`, `DeterministicPolicyEvaluator`, `ContextualRiskEvaluator`, `EnforcementController`, `HumanApprovalManager`, `ConstraintEnforcer`, `ExecutionVerifier`, `EvidenceRecorder`.
- **Cross-Framework Deterministic Generalization (M3B–M3D.3):** `CustomAgentAdapter`, `LangGraphAdapter`, `CrewAIAdapter`, and `AutoGenAdapter` achieved `24/24` protected-cell consistency across `LocalFilesystem`, `LocalHTTP`, and `LocalSQLite` (`144` runs, `48/48` randomized trials, `10/10` common-mode probes, `40/40` framework mutations, `150` passing tests).
- **Authenticated Subprocess Execution (M3D.1–M3D.1.2):** `SubprocessWorkerLauncher` + `subprocess_worker.py` enforce per-launch `HMAC-SHA256` over an inherited anonymous pipe, env scrubbing, canonical FS jail, loopback HTTP allowlist, and parameterized SQLite.
- **Live LLM Infrastructure (M3C.2–M3C.2.5):** `LLMBackedAgentRunner` (`experiments/agentdojo/llm_agent.py`), `model_registry.py`, `gemini_schema.py` (omits unsupported `seed` for Gemini OpenAI-compatible endpoint), `.env` loader (`python-dotenv`), and `SessionProvenanceTracker` + `GoalAwareEvaluator` + `HumanApprovalManager` integrated in `m3c2_llm_runner.py`.

## 2. Evidence Classification
1. **Deterministic framework invocation:** **Demonstrated** (`M3B.4`, `M3D.2`, `M3D.3`).
2. **Live LLM-generated tool invocation (single-agent AgentDojo):** **Demonstrated** (`M3C.2.5`: `12/12` Gemini `gemini-2.5-flash` episodes).
3. **Live LLM-generated tool invocation across LangGraph/CrewAI/AutoGen + M3D worker environments:** **Not yet demonstrated** (target of M3E).
4. **Independently verified real side effects (`LOCAL_REAL`):** **Demonstrated** deterministically (`M3D.1`–`M3D.3`); not yet tested with live LLM tool-call generation.
