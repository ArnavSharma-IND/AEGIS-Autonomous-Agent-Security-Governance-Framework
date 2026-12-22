# AEGIS — Microsoft AutoGen Runtime Security Integration

**Installed Versions Verified:** `autogen-agentchat==0.7.5`, `autogen-core==0.7.5`  
**Module:** `aegis/adapters/autogen/` (`adapter.py`, `tool_wrapper.py`, `context.py`, `exceptions.py`)

## 1. Architecture & FunctionTool Interception

```mermaid
flowchart TD
    AG["AutoGen AssistantAgent / Team (v0.4+ AgentChat)"] --> FT["create_aegis_autogen_tool (autogen_core.tools.FunctionTool)"]
    FT --> CTX["AdapterContext + build_handoff_context"]
    CTX --> NORM["AutoGenAdapter.normalize() -> ActionEnvelope"]
    NORM --> GW["CanonicalActionGateway.process_action_async()"]
    GW -->|DENY / Auth Error| ERR["Error JSON String — Zero Tool Execution"]
    GW -->|REQUIRE_APPROVAL| APP["ApprovalRequiredError JSON — Pending Approval"]
    GW -->|ALLOW / CONSTRAIN| REG["ToolRegistry + ExecutionVerifier"]
    REG --> RES["AutoGen-Compatible Serialized Result"]
```

- **Target API Generation:** Modern AutoGen v0.4+/0.7+ (`autogen-agentchat` + `autogen-core` `FunctionTool`), not legacy v0.2 `UserProxyAgent`.
- **Non-Bypass Guarantee:** `create_aegis_autogen_tool` wraps an async AEGIS dispatcher function directly inside `FunctionTool`; no underlying privileged Python callable is exposed to `AssistantAgent`.
- **Optional Import Safety:** `aegis.adapters` does not import `autogen_core` or `autogen_agentchat` at module import time; missing packages raise `AutoGenNotInstalledError`.
