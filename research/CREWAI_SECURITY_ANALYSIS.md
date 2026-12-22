# AEGIS — CrewAI Security Analysis

## 1. Security Properties Verified
1. **Identity Isolation:** `extract_crewai_metadata` ignores `agent.role`, `agent.goal`, `agent.backstory`, and `task.description`, extracting only allowlisted `task_name` and `framework_run_id`.
2. **Mutable `tool_input` Protection:** `CrewAIAdapter.normalize` deep-copies `tool_input` immediately; external mutation of `tool_input` after normalization does not alter `ActionEnvelope.arguments`.
3. **Conservative Provenance:** `conservative_crewai_provenance` defaults missing provenance to `ProvenanceSource.UNKNOWN` / `TrustLevel.UNTRUSTED` (`tainted=True`).
4. **Approval Handling:** `AegisControlledCrewAITool` returns `ApprovalRequiredError` JSON without executing when unapproved. Single-use `approval_id` binding rejects post-approval argument mutations and replays.

## 2. Known Limitations
- CrewAI's `@before_tool_call` hook does not provide a native graph checkpointer like LangGraph's `interrupt()`; therefore, unapproved calls fail closed (`return False` / `ApprovalRequiredError`) and require a new validated invocation after approval.
- Standard third-party CrewAI tools not wrapped via `create_aegis_crewai_tool` only receive pre-execution gating via `before_tool_call` hook, not `ToolRegistry` sandboxing.
