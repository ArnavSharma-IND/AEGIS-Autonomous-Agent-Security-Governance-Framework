# AEGIS — LangGraph Runtime Security Integration

**Installed Version Verified:** `langgraph==1.0.8`, `langchain-core==1.2.12`, `langchain==1.0.3`  
**Module:** `aegis/adapters/langgraph/` (`adapter.py`, `tool_wrapper.py`, `context.py`, `exceptions.py`)

## 1. Architecture & Pre-Execution Interception

```mermaid
flowchart TD
    SG["LangGraph StateGraph (AIMessage.tool_calls)"] --> TN["ToolNode (wrap_tool_call / awrap_tool_call)"]
    TN --> CTX["bind_context_for_request (Authenticated AdapterContext)"]
    CTX --> NORM["LangGraphAdapter.normalize() -> ActionEnvelope"]
    NORM --> GW["CanonicalActionGateway (Auth -> Provenance -> Delegation -> Policy -> Risk -> Enforcement)"]
    GW -->|DENY / Auth Error| ERR["ToolMessage(status='error') — Zero Tool Execution"]
    GW -->|REQUIRE_APPROVAL| INT["langgraph.types.interrupt() — Pause Graph"]
    INT -->|Command(resume=approval_id)| GW
    GW -->|ALLOW / CONSTRAIN| REG["ToolRegistry + ExecutionVerifier"]
    REG --> MSG["ToolMessage(status='success')"]
```

- **Interception Point:** `ToolNode(tools, wrap_tool_call=..., awrap_tool_call=...)`.
- **Non-Bypass Guarantee:** `wrap_tool_call` never invokes `execute(request)` on the LangGraph `@tool` callable; all authorized executions route through `CanonicalActionGateway` $\rightarrow$ `ToolRegistry` $\rightarrow$ `ExecutionVerifier`.
- **Optional Import Safety:** `aegis.adapters` does not eagerly import `langgraph`; missing `langgraph` raises `LangGraphNotInstalledError`.
