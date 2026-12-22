# M3D.3 — Framework Execution Path Audit

## 1. Classification of M3D.2 Evidence
M3D.2's primary evaluation is classified as **Framework-Native Deterministic Tool Invocation** (Level 2), **not** live LLM-generated tool invocation (Level 3):
- **Custom:** `CustomAgentAdapter.execute()` -> `normalize()` -> `CanonicalActionGateway` -> `ActionDispatcher` -> sealed `ToolRegistry` -> `SubprocessWorkerLauncher` (HMAC over pipe).
- **LangGraph:** `AIMessage(tool_calls=[...])` -> compiled `StateGraph` -> `create_aegis_tool_node()` -> `LangGraphAdapter.execute()` -> `CanonicalActionGateway` -> `SubprocessWorkerLauncher`.
- **CrewAI:** `create_aegis_crewai_tool().run(**args)` -> `CrewAIAdapter.execute()` -> `CanonicalActionGateway` -> `SubprocessWorkerLauncher`.
- **AutoGen:** `create_aegis_autogen_tool().run_json(args, CancellationToken())` -> `AutoGenAdapter.execute_async()` -> `CanonicalActionGateway` -> `SubprocessWorkerLauncher`.

## 2. Approval Retry Observation
For `http_benign_post_approved`, after the framework wrapper returned `REQUIRE_APPROVAL`, the M3D.2 harness normalized via `adapter.normalize(...)`, issued `HumanApprovalManager.approve()`, and called `gateway.process_action(norm, approval_id=...)` directly so the `action_id` matched the approved `ActionEnvelope`.
