# M3D.2 — Framework Integration Validation

## 1. Real Framework Invocation Paths
All four frameworks executed real framework tool wrappers backed by `SubprocessWorkerLauncher`:
- `CustomAgentAdapter.execute()`
- `LangGraphAdapter` + `create_aegis_tool_node()` + `StateGraph.compile().invoke()`
- `CrewAIAdapter` + `create_aegis_crewai_tool().run()`
- `AutoGenAdapter` + `create_aegis_autogen_tool().run_json()`

## 2. Gaps Discovered & Fixed During Integration
1. `_DEFAULT_TOOL_OPERATIONS` in `aegis/adapters/{langgraph,crewai,autogen}/context.py` lacked `fs_*`, `http_*`, and `sqlite_*` tools, causing them to infer `OperationType.UNKNOWN` (`DENY`). Updated all three consistently.
2. `infer_resource()` in all three lacked `"url"`, and `AutoGen` `FunctionTool` wrapper lacked `url`, `payload`, `row`, `where`, `set_values` parameters. Adding them resolved all benign execution failures.
