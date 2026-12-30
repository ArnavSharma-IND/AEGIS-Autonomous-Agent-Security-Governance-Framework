# AEGIS — Framework Compatibility Matrix

**Access Date:** 2026-12-16  
**Primary Sources:**
- LangGraph Official Docs (`https://docs.langchain.com/oss/python/langchain/middleware/built-in#human-in-the-loop`, `ToolNode.wrap_tool_call`)
- CrewAI Official Docs (`https://docs.crewai.com/`, `@before_tool_call`, `ToolCallHookContext`)
- Microsoft AutoGen Official Docs (`https://microsoft.github.io/autogen/stable/`, `autogen_core.tools.FunctionTool`)

| Capability | LangGraph (`langgraph>=0.2`) | CrewAI (`crewai>=0.80`) | Microsoft AutoGen (`autogen-agentchat>=0.4`) |
| --- | --- | --- | --- |
| **Pre-execution interception** | `ToolNode(wrap_tool_call=...)` / `awrap_tool_call` intercepts before `execute(request)` | `@before_tool_call` hook returning `False` cancels execution | Wrap callable passed to `autogen_core.tools.FunctionTool` |
| **Tool argument normalization** | `request.tool_call["name"]`, `request.tool_call["args"]` | `context.tool_name`, `context.tool_input` (dict) | `FunctionTool` JSON schema args dict |
| **Identity propagation** | Read from `request.runtime` / graph `RunnableConfig` (never trust LLM args) | Read from `AdapterContext` bound to `Crew`/`Task` | Read from `AdapterContext` bound to agent/team session |
| **Provenance propagation** | Track `ToolMessage` / retrieved doc origin in graph state | Track via `@after_tool_call` + `Task` context metadata | Track via message/tool-output wrapper metadata |
| **Delegation tracking** | Map multi-agent subgraph handoffs into `DelegationHop` | Map `Agent` delegation (`allow_delegation`) into `DelegationHop` | Map `AssistantAgent` / team handoffs into `DelegationHop` |
| **Approval pause/resume** | Native `interrupt(...)` inside `wrap_tool_call` + `Command(resume=...)` | `@before_tool_call` pauses/blocks; external resume supplies `approval_id` | Async future/callback pause or `UserProxyAgent` turn |
| **Result translation** | Return `ToolMessage(content=..., tool_call_id=...)` | Return formatted string or `False` on block | Return tool output string / raise error on block |
| **Execution verification** | Route execution through `ToolRegistry` or verify `ToolMessage` | Prohibit in-place `tool_input` mutation; route via `ToolRegistry` | Route wrapped `FunctionTool` execution via `ToolRegistry` |
| **Evidence correlation** | Correlate `request.tool_call["id"]` as `tool_call_id` | Correlate `task.name` + `agent.role` in allowlisted metadata | Correlate `agent.name` + `session_id` |

## Key Version & Security Risks
1. **CrewAI Mutable `tool_input`:** `ToolCallHookContext.tool_input` is mutable in-place; adapter must deep-copy and prohibit silent argument rewriting outside `AuthorizedAction`.
2. **AutoGen v0.2 vs v0.4+ Split:** Legacy `autogen` (v0.2, `UserProxyAgent.human_input_mode`) is incompatible with `autogen-agentchat` / `autogen-core` (v0.4+, `FunctionTool`). AEGIS targets `v0.4+`.
3. **LangGraph Checkpointer Requirement:** `interrupt()` requires a configured LangGraph checkpointer (`MemorySaver` or persistent checkpointer) to pause/resume approvals.
