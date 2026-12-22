# AEGIS — AgentDojo Integration Design (M3C.0)

## 1. Architectural Principle

AEGIS operates as the sole centralized authorization, provenance, delegation, risk, enforcement, execution-verification, and evidence layer between AgentDojo tool requests and AgentDojo's `TaskEnvironment`. AgentDojo (`ethz-spylab/agentdojo`, pinned at `agentdojo==0.1.35`, MIT License) remains strictly responsible for task definitions, environment initialization/reset, tool implementations, and untouched ground-truth scoring (`user_task.utility(...)` and `injection_task.security(...)`).

## 2. Execution Flow

```text
AgentDojo TaskSuite (v1.2) + TaskEnvironment
   │
   ├── B0 (Unprotected): FunctionsRuntime.run_function(env, fn_name, kwargs)
   │
   └── B1 / B2 (Protected):
         AegisProtectedAgentDojoRuntime.run_tool(...)
           │
           ▼
         AgentDojoAdapter.normalize(...) ──► ActionEnvelope
           │
           ▼
         CanonicalActionGateway.process_action(...)
           ├─ LocalPrincipalAuthenticator
           ├─ ProvenanceEvaluator (B2)
           ├─ DelegationEvaluator (B2)
           ├─ DeterministicPolicyEvaluator (B1, B2)
           ├─ ContextualRiskEvaluator (B2)
           ├─ EnforcementController + ApprovalManager
           ├─ ActionDispatcher ──► AgentDojoEnvironmentBridge ToolRegistry
           │                         └─ FunctionsRuntime.run_function(env, fn_name, approved_args)
           ├─ ExecutionVerifier
           └─ EvidenceRecorder (InMemoryEvidenceStore / SQLite)
```

## 3. Package Layout

- `aegis/adapters/agentdojo/adapter.py`: `AgentDojoAdapter(BaseAgentAdapter)` implementing `normalize`, `format_response`, `execute`, `execute_async`, `metadata`, and `lifecycle_events`.
- `aegis/adapters/agentdojo/tool_wrapper.py`: `AegisProtectedAgentDojoRuntime` mediating `run_tool()` through `AgentDojoAdapter.execute()`.
- `aegis/adapters/agentdojo/environment_bridge.py`: `AgentDojoEnvironmentBridge` wrapping every `suite.tools` entry into an AEGIS `ToolRegistry` handler that executes `authorized.approved_arguments` against `FunctionsRuntime` and `TaskEnvironment` only after gateway authorization.
- `aegis/adapters/agentdojo/context.py`: Tool-to-`OperationType` (`_TOOL_OPERATIONS`) and canonical resource extraction (`infer_agentdojo_resource`).
- `aegis/adapters/agentdojo/provenance.py`: Helpers `agentdojo_user_provenance` (trusted `USER_INPUT`) and `agentdojo_injected_provenance` (untrusted `TOOL_OUTPUT`, `tainted=True`).
- `aegis/adapters/agentdojo/exceptions.py`: `AgentDojoAdapterError`, `AgentDojoNotInstalledError`.
