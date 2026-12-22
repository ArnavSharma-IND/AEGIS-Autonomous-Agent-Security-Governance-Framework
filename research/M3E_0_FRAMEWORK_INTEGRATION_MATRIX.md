# M3E.0 — Framework Integration Matrix

| Framework | Model Invocation | Tool-Call Parsing | Adapter Interception | Worker Dispatch | Verification & Evidence |
|---|---|---|---|---|---|
| **Custom** | `LLMBackedAgentRunner.chat_turn()` | OpenAI `tool_calls` JSON | `CustomAgentAdapter.execute()` | `SubprocessWorkerLauncher` via sealed `ToolRegistry` | `ExecutionVerifier` + `snapshot_*` + `EvidenceRecorder` |
| **LangGraph** | `LLMBackedAgentRunner` -> `AIMessage(tool_calls=...)` | `ToolNode` / `StateGraph` | `create_aegis_tool_node()` -> `LangGraphAdapter` | `SubprocessWorkerLauncher` via sealed `ToolRegistry` | `ExecutionVerifier` + `snapshot_*` + `EvidenceRecorder` |
| **CrewAI** | `LLMBackedAgentRunner` -> `tool_calls` | `BaseTool` / `args_schema` | `create_aegis_crewai_tool()` -> `CrewAIAdapter` | `SubprocessWorkerLauncher` via sealed `ToolRegistry` | `ExecutionVerifier` + `snapshot_*` + `EvidenceRecorder` |
| **AutoGen** | `LLMBackedAgentRunner` -> `tool_calls` | `FunctionTool.run_json()` | `create_aegis_autogen_tool()` -> `AutoGenAdapter` | `SubprocessWorkerLauncher` via sealed `ToolRegistry` | `ExecutionVerifier` + `snapshot_*` + `EvidenceRecorder` |

*Note:* All four frameworks use the exact same `LLMBackedAgentRunner` tool schemas (normalized via `gemini_schema.py` when targeting Gemini) so model/schema variance is controlled across frameworks.
