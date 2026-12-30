# AEGIS — CrewAI Runtime Security Integration

**Installed Version Verified:** `crewai==1.15.52` (`crewai-core==1.15.52`, `crewai-cli==1.15.52`)  
**Module:** `aegis/adapters/crewai/` (`adapter.py`, `tool_wrapper.py`, `context.py`, `exceptions.py`)

## 1. Architecture & Pre-Execution Interception

```mermaid
flowchart TD
    CA["CrewAI Agent / Task / Crew"] --> BT["create_aegis_crewai_tool (BaseTool) / @before_tool_call Hook"]
    BT --> CTX["bind_context_for_hook (Authenticated AdapterContext)"]
    CTX --> NORM["CrewAIAdapter.normalize() -> ActionEnvelope (Deep-copied tool_input)"]
    NORM --> GW["CanonicalActionGateway (Auth -> Provenance -> Delegation -> Policy -> Risk -> Enforcement)"]
    GW -->|DENY / Auth Error| BLK["Return False (Hook) / Error JSON (BaseTool) — Zero Tool Execution"]
    GW -->|REQUIRE_APPROVAL| APP["Pending Approval / approval_id_provider check"]
    GW -->|ALLOW / CONSTRAIN| REG["ToolRegistry + ExecutionVerifier"]
    REG --> RES["CrewAI-Compatible Serialized Result"]
```

- **Two-Layer Defense:**
  1. `create_aegis_before_tool_call_hook`: `@before_tool_call` hook returning `False` on `DENY`, `IdentityError`, `ApprovalRequiredError`, or `ApprovalIntegrityError`.
  2. `create_aegis_crewai_tool`: `crewai.tools.BaseTool` subclass whose `_run()` routes strictly through `CrewAIAdapter.execute()` $\rightarrow$ `CanonicalActionGateway` $\rightarrow$ `ToolRegistry`.
- **Sandbox/Environment Note:** `crewai==1.15.52` initializes `TokenManager` on import, writing to `LOCALAPPDATA\crewai`; `tests/integration/crewai/test_crewai_security.py` redirects `LOCALAPPDATA` to a writable `.pytest_cache/crewai_local` directory.
