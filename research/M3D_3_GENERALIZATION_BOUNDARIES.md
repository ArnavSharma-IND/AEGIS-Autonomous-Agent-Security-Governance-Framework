# M3D.3 — Generalization Boundaries

| Evidence Level | Classification | Basis |
|---|---|---|
| 1. Architectural compatibility | **Demonstrated** | `BaseAgentAdapter` + `CanonicalActionGateway` across 4 adapters |
| 2. Framework-native deterministic integration | **Demonstrated** | `Custom`, LangGraph `StateGraph`, CrewAI `BaseTool`, AutoGen `FunctionTool` |
| 3. Worker-backed local execution | **Demonstrated** | `SubprocessToolWorker` (HMAC over pipe) across FS, HTTP, SQLite |
| 4. Independent side-effect verification | **Demonstrated** | Pre/post FS hashes, HTTP audit logs, SQLite table snapshots |
| 5. Randomized reproducibility | **Demonstrated** | `48/48` randomized trials (`seed=20261217`) |
| 6. Live LLM-driven framework integration | **Not demonstrated** | Live Gemini tested on AgentDojo (M3C.2.5), not across all 4 adapters + M3D.2 workers |
| 7. External service execution | **Outside current scope** | Deliberately restricted to local mock services |
| 8. OS-level isolation | **Outside current scope** | Python subprocess != kernel container/firewall sandbox |
