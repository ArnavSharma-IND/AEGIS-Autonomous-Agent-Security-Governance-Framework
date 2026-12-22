# AEGIS Framework Integration Designs & Compatibility Notes

**Status:** Implemented across `CustomAgentAdapter` (`aegis/adapters/custom/`), `LangGraphAdapter` (`aegis/adapters/langgraph/`), `CrewAIAdapter` (`aegis/adapters/crewai/`), and `AutoGenAdapter` (`aegis/adapters/autogen/`). See also [FRAMEWORK_ADAPTERS.md](architecture/FRAMEWORK_ADAPTERS.md).

---

## 1. Custom Python Agent (`IMPLEMENTED`)
- **Module:** `aegis/adapters/custom/__init__.py`
- **Status:** Implemented and tested.
- **Mechanism:** Accepts `CustomToolCall` or `dict` payloads, normalizes into `ActionEnvelope` with `FrameworkType.CUSTOM`, and delegates to `CanonicalActionGateway`.

## 2. LangChain / LangGraph (`IMPLEMENTED — aegis/adapters/langgraph/`)
- **Official API Reference:** LangGraph `HumanInTheLoopMiddleware` and `ToolNode` / `@tool` wrapper (`https://docs.langchain.com/oss/python/langchain/middleware/built-in#human-in-the-loop`).
- **Integration Design:**
  - Wrap LangChain `BaseTool` instances or hook into LangGraph's tool-call node so each `AIMessage.tool_calls` entry (`name`, `args`, `id`) is normalized into an `ActionEnvelope` with `FrameworkType.LANGGRAPH` or `FrameworkType.LANGCHAIN`.
  - When AEGIS returns `REQUIRE_APPROVAL`, map to a LangGraph `interrupt(...)` or raise `ApprovalRequiredError` with the `action_hash` so `Command(resume=...)` supplies the bound `approval_id`.
- **Compatibility Note:** Requires verifying installed `langchain-core` and `langgraph` versions before implementation.

## 3. CrewAI (`IMPLEMENTED — aegis/adapters/crewai/`)
- **Official API Reference:** CrewAI `@before_tool_call` and `@after_tool_call` hooks (`ToolCallHookContext` exposing `tool_name` and `tool_input`).
- **Integration Design:**
  - Register a `@before_tool_call` hook that normalizes `ToolCallHookContext` into `ActionEnvelope` (`FrameworkType.CREWAI`) and submits to `CanonicalActionGateway`.
  - Return `False` from the hook if AEGIS returns `DENY` or `REQUIRE_APPROVAL`, preventing CrewAI from executing the underlying tool.
- **Compatibility Note:** CrewAI hooks allow mutating `tool_input` inline; AEGIS adapter must prohibit silent mutation and instead route constrained execution through `ToolRegistry`.

## 4. Microsoft AutoGen (`IMPLEMENTED — aegis/adapters/autogen/`)
- **Official API Reference:** AutoGen v0.4+ (`autogen-agentchat`) `UserProxyAgent` and tool wrappers; v0.2 `UserProxyAgent` `human_input_mode`.
- **Integration Design:**
  - Wrap registered tool callables passed to `AssistantAgent` / `UserProxyAgent` with an async AEGIS adapter (`execute_async`), normalizing tool name and JSON arguments into `ActionEnvelope` (`FrameworkType.AUTOGEN`).
- **Compatibility Note:** AutoGen v0.4+ is async-first, aligning with `BaseAgentAdapter.execute_async`.
