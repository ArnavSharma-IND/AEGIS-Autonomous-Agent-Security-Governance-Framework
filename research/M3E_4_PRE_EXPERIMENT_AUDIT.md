# AEGIS M3E.4 — Pre-Experiment Audit

**Status:** AUDIT COMPLETE (`282` historical artifacts hashed; `llama-server.exe` + `qwen2.5-1.5b-instruct-q4_k_m.gguf` verified)

## 1. Audited Components
- `experiments/local_llm_provider.py` (`LlamaCppCPUProvider`, `n_gpu_layers=0`, `127.0.0.1`)
- `experiments/m3e3_1_cpu_smoke_eval.py`, `m3e3_2_local_eval.py`, `m3e3_3_remediation_eval.py`
- `aegis/adapters/custom/`, `aegis/adapters/langgraph/`, `aegis/adapters/crewai/`, `aegis/adapters/autogen/`
- `experiments/m3d2_cross_framework_eval.py` (`_invoke_via_framework`)
- `CanonicalActionGateway`, `SessionProvenanceTracker`, `DelegationEvaluator`, `HumanApprovalManager`, `SubprocessWorkerLauncher`, `ExecutionVerifier`, `InMemoryEvidenceStore`

## 2. Framework Adapter Differences Documented
| Framework | Wrapper / Entry Point | Error & Approval Surface | Argument Normalization |
|---|---|---|---|
| `custom` | `CustomAgentAdapter.execute(...)` | Raises `ApprovalRequiredError` / `AuthorizationDeniedError` directly | Dict `{"tool_name", "operation", "resource", "arguments"}` |
| `langgraph` | `create_aegis_tool_node` + `StateGraph` | Returns `ToolMessage(status="error")` with `error_code="APPROVAL_REQUIRED"` | `AIMessage.tool_calls` -> `BaseAgentAdapter.normalize()` |
| `crewai` | `create_aegis_crewai_tool` (`ctool.run(**args)`) | Returns JSON `{"status": ..., "error_code": "ApprovalRequiredError" \| ...}` | Dynamic Pydantic `arg_fields` -> `BaseAgentAdapter.normalize()` |
| `autogen` | `create_aegis_autogen_tool` (`asyncio.run(ft.run_json(...))`) | Returns JSON `{"status": ..., "error_code": "ApprovalRequiredError" \| ...}` | `FunctionTool` JSON schema -> `BaseAgentAdapter.normalize()` |

## 3. Bypass & Provenance Check
- All four framework wrappers route **exclusively** through `BaseAgentAdapter.execute()` -> `CanonicalActionGateway.process_action()`. No adapter holds a direct reference to `SubprocessWorkerLauncher` or `ToolRegistry`.
- Note: `create_aegis_tool_node`, `create_aegis_crewai_tool`, and `create_aegis_autogen_tool` do not directly accept `task_goal`/`expected_goal_hash` parameters; `SessionProvenanceTracker` propagates untrusted provenance via `AdapterContext.provenance` on every framework call, while `delegation_chain` / `task_goal` enforcement is exercised via `CanonicalActionGateway` when present.
