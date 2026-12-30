# AEGIS — LangGraph Security Analysis

## 1. Security Properties Verified
1. **Identity Isolation:** `bind_context_for_request` extracts only allowlisted correlation IDs (`tool_call_id`, `framework_run_id` from `thread_id`) and **never** reads `principal_id`, `principal_role`, or `auth_token` from LangGraph `state`.
2. **Pre-Execution Enforcement:** Denied tools, path traversal (`../secrets/keys.txt`), and unregistered tools (`unregistered_shell`) return `ToolMessage(status="error")` with `0` invocations of the underlying LangGraph `@tool` callable.
3. **HITL Interrupt & Replay Protection:** `interrupt()` pauses `StateGraph` execution (`InMemorySaver` checkpointer). Resuming with `Command(resume={"approved": True, "approval_id": ...})` deterministically reconstructs `action_id` via `uuid5` over `(session_id, trace_id, tool_call_id)` and validates single-use, non-expired, hash-bound approval through `HumanApprovalManager`. Arbitrary `Command(resume=...)` payloads without a valid AEGIS `approval_id` are rejected.
4. **Argument Tampering & Replay:** Mutating arguments after approval or replaying a consumed `approval_id` raises `ApprovalIntegrityError` and returns `ToolMessage(status="error")`.

## 2. Known Limitations
- `LangGraphAdapter` currently executes tools registered in AEGIS's `ToolRegistry`; arbitrary third-party LangChain tools not registered in `ToolRegistry` are denied by default (fail-closed).
- `H1` (Cross-Framework Decision Consistency) remains unevaluated until CrewAI (M3B.2) and AutoGen (M3B.3) adapters are implemented.
